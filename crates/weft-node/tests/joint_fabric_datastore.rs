//! The Joint Fabric Datastore cluster (Core 11.24) end to end: access on
//! the anchored fabric with the Administrator CAT only, the attributes,
//! every command with its errors, the state machine of the entries as the
//! application carries changes to the nodes, RefreshNode, the periodic
//! review, capacity, persistence and fabric removal.

mod support;

use std::time::{Duration, Instant};

use support::wire::*;
use support::{IPK, NODE, icac, rcac, status, vector, vector_key};
use weft_cert::MatterCert;
use weft_cert::cert::{Extension, key_identifier};
use weft_cert::dn::{self, AttrValue};
use weft_crypto::{Drbg, KeyPair};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::joint_fabric_datastore::{
    self as jf, AccessControlEntry, AclAuthMode, AclPrivilege, AclTarget, AdminEntry,
    BindingTarget, DatastoreRequest, DatastoreState, EpochKey as Epoch, Formation, GroupEntry,
    GroupKeySet, ID, NodeContents, NodeOp, attr, client, cmd,
};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_session::fabric::{EpochKey, OperationalCredentials};
use weft_tlv::Value;

const CLUSTER_REVISION: u32 = 0xFFFD;
/// The Administrator CAT at version 1, as a NOC carries it.
const ADMIN_CAT: u32 = 0xFFFF_0001;
const ANCHOR_NODE: u64 = 0x0000_0000_0000_A0A0;
const DEVICE: u64 = 0x0000_0000_0000_D001;

// ----- credentials -------------------------------------------------------------

/// A NOC for `node_id` with these CATs, issued by the example ICAC.
fn noc_with_cats(public_key: &[u8; 65], node_id: u64, cats: &[u32], drbg: &mut Drbg) -> Vec<u8> {
    let mut c = MatterCert::decode(&vector("noc.tlv")).unwrap();
    c.subject.0.retain(|a| a.tag != dn::NOC_CAT);
    for a in c.subject.0.iter_mut() {
        if a.tag == dn::NODE_ID {
            a.value = AttrValue::Id(node_id);
        }
    }
    for &cat in cats {
        c.subject.0.push(dn::Attribute {
            tag: dn::NOC_CAT,
            value: AttrValue::Id(cat.into()),
        });
    }
    c.public_key = *public_key;
    for e in c.extensions.iter_mut() {
        if let Extension::SubjectKeyId(k) = e {
            *k = key_identifier(&c.public_key);
        }
    }
    c.sign(&vector_key("icac"), drbg);
    c.encode()
}

/// Gives admin `a` a NOC with `cats` and opens a CASE session with it.
fn case_with_cats(w: &mut World, a: usize, cats: &[u32]) -> SessionHandle {
    let key = KeyPair::generate(&mut w.drbg);
    let noc = noc_with_cats(
        &key.public_key().to_uncompressed(),
        w.admins[a].node_id,
        cats,
        &mut w.drbg,
    );
    let c = OperationalCredentials::new(
        1,
        rcac(),
        Some(icac()),
        noc,
        key,
        &[EpochKey {
            start_time: 0,
            key: IPK,
        }],
    )
    .unwrap();
    w.admins[a].sm.set_fabrics(vec![c.clone()]);
    w.admins[a].creds = Some(c);
    w.case(a, NODE).expect("CASE")
}

// ----- the Joint Fabric ---------------------------------------------------------

fn ipk() -> GroupKeySet {
    GroupKeySet {
        id: 0,
        epoch_keys: [
            Epoch {
                key: Some(IPK),
                start_time: Some(0),
            },
            Epoch::default(),
            Epoch::default(),
        ],
    }
}

fn key_set(id: u16, k: u8) -> GroupKeySet {
    GroupKeySet {
        id,
        epoch_keys: [
            Epoch {
                key: Some([k; 16]),
                start_time: Some(1_000),
            },
            Epoch {
                key: Some([k + 1; 16]),
                start_time: Some(2_000),
            },
            Epoch::default(),
        ],
    }
}

fn group(group: u16, key_set: Option<u16>, cat: Option<u16>, version: Option<u16>) -> GroupEntry {
    GroupEntry {
        group,
        name: format!("group {group}"),
        key_set,
        cat,
        cat_version: version,
        permission: AclPrivilege::Operate,
    }
}

fn anchor() -> AdminEntry {
    AdminEntry {
        node: ANCHOR_NODE,
        name: "Anchor".into(),
        vendor_id: 0xFFF1,
        icac: icac(),
    }
}

fn formation() -> Formation {
    Formation {
        anchor_root_ca: rcac(),
        anchor_node: ANCHOR_NODE,
        anchor_vendor: 0xFFF1,
        name: "Home".into(),
        ipk: ipk(),
        anchor: anchor(),
        administrator_group: GroupEntry {
            group: 0x0F01,
            name: "Administrators".into(),
            key_set: None,
            cat: Some(jf::ADMINISTRATOR_CAT),
            cat_version: Some(1),
            permission: AclPrivilege::Administer,
        },
        anchor_group: GroupEntry {
            group: 0x0F02,
            name: "Anchor".into(),
            key_set: None,
            cat: Some(jf::ANCHOR_CAT),
            cat_version: Some(1),
            permission: AclPrivilege::Administer,
        },
    }
}

fn acl(privilege: AclPrivilege, subjects: &[u64]) -> AccessControlEntry {
    AccessControlEntry {
        privilege,
        auth_mode: AclAuthMode::Case,
        subjects: Some(subjects.to_vec()),
        targets: Some(vec![AclTarget {
            cluster: Some(6),
            endpoint: None,
            device_type: None,
        }]),
    }
}

fn unicast(node: u64, endpoint: u16, cluster: Option<u32>) -> BindingTarget {
    BindingTarget {
        node: Some(node),
        group: None,
        endpoint: Some(endpoint),
        cluster,
    }
}

// ----- the world ----------------------------------------------------------------

struct T {
    w: World,
    a: usize,
    /// CASE with the Administrator CAT.
    s: SessionHandle,
    /// CASE without it.
    plain: SessionHandle,
    fabric: u8,
}

fn config(review: Option<Duration>) -> NodeConfig {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.joint_fabric_datastore = Some(jf::Config {
        review_interval: review,
    });
    cfg
}

fn unformed(review: Option<Duration>) -> T {
    let mut w = World::configured(
        CommissioningFlow::Standard,
        config(review),
        MemoryStore::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (fabric, plain) = w.commission(a, NODE);
    let s = case_with_cats(&mut w, a, &[ADMIN_CAT]);
    T {
        w,
        a,
        s,
        plain,
        fabric,
    }
}

fn setup_with(review: Option<Duration>) -> T {
    let mut t = unformed(review);
    let f = t.fabric;
    assert_eq!(t.ds(|d| d.form(f, formation())), Ok(()));
    t
}

fn setup() -> T {
    setup_with(None)
}

impl T {
    fn ds<R>(&mut self, f: impl FnOnce(&mut jf::Datastore) -> R) -> R {
        let now = self.w.now;
        self.w
            .node
            .joint_fabric_datastore(now, f)
            .unwrap()
            .expect("datastore")
    }

    fn invoke_on(&mut self, s: SessionHandle, command: u32, fields: Value) -> Status {
        let r = self.w.invoke(self.a, s, ID, command, fields, None).unwrap();
        status(&r).status
    }

    fn invoke(&mut self, command: u32, fields: Value) -> Status {
        self.invoke_on(self.s, command, fields)
    }

    fn read(&mut self, a: u32) -> Result<Value, Status> {
        self.w.read(self.a, self.s, ID, a)
    }

    fn view(&mut self) -> client::View {
        client::View::decode(|a| self.read(a).ok()).expect("every attribute")
    }

    fn requests(&mut self) -> Vec<DatastoreRequest> {
        self.w.node.take_joint_fabric_requests()
    }

    /// The node requests: (id, node, op).
    fn ops(&mut self) -> Vec<(u64, u64, NodeOp)> {
        self.requests()
            .into_iter()
            .filter_map(|r| match r {
                DatastoreRequest::Node { id, node, op, .. } => Some((id, node, op)),
                DatastoreRequest::Full { .. } => None,
            })
            .collect()
    }

    fn answer(&mut self, id: u64, outcome: Result<(), Status>) {
        assert!(self.ds(|d| d.completed(id, outcome)));
    }

    fn answer_all(&mut self, outcome: Result<(), Status>) {
        for (id, _, _) in self.ops() {
            self.answer(id, outcome);
        }
    }

    /// A node in the Datastore, refreshed with these contents.
    fn add_node(&mut self, node: u64, contents: NodeContents) {
        assert_eq!(
            self.invoke(cmd::ADD_PENDING_NODE, client::add_pending_node(node, "dev")),
            Status::SUCCESS
        );
        self.refresh(node, contents);
    }

    fn refresh(&mut self, node: u64, contents: NodeContents) {
        assert_eq!(
            self.invoke(cmd::REFRESH_NODE, client::refresh_node(node)),
            Status::SUCCESS
        );
        let ops = self.ops();
        let [(id, n, NodeOp::Read)] = ops.as_slice() else {
            panic!("a read: {ops:?}")
        };
        assert_eq!(*n, node);
        let id = *id;
        assert!(self.ds(|d| d.read_completed(id, Ok(contents))));
    }
}

fn device_contents() -> NodeContents {
    NodeContents {
        endpoints: vec![1, 2],
        groups: vec![],
        bindings: vec![],
        key_sets: vec![0],
        acl: vec![],
    }
}

fn state_of(v: &client::View, node: u64) -> DatastoreState {
    v.nodes
        .iter()
        .find(|n| n.node == node)
        .expect("node")
        .status
        .state
}

// ----- access ---------------------------------------------------------------------

// The cluster answers only on a fabric the node anchors, and only to an
// administrator with the Administrator CAT; its revision is 1.
// req: CORE-11.24-001, CORE-11.24-002, CORE-11.24-003, CORE-11.24.1-001
#[test]
fn accessible_only_to_anchor_fabric_administrators() {
    let mut t = unformed(None);
    // Not anchoring yet: not accessible.
    assert_eq!(t.read(attr::NODE_LIST), Err(Status::UNSUPPORTED_ACCESS));
    assert_eq!(
        t.invoke(cmd::ADD_PENDING_NODE, client::add_pending_node(DEVICE, "x")),
        Status::UNSUPPORTED_ACCESS
    );
    let f = t.fabric;
    assert_eq!(t.ds(|d| d.form(f, formation())), Ok(()));
    assert_eq!(t.ds(|d| d.form(f, formation())), Err(jf::FormError::Formed));
    assert_eq!(
        t.w.read(t.a, t.s, ID, CLUSTER_REVISION),
        Ok(Value::Unsigned(1))
    );
    assert!(t.read(attr::NODE_LIST).is_ok());
    // An administrator without the Administrator CAT.
    let plain = t.plain;
    assert_eq!(
        t.w.read(t.a, plain, ID, attr::NODE_LIST),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    assert_eq!(
        t.invoke_on(
            plain,
            cmd::ADD_PENDING_NODE,
            client::add_pending_node(DEVICE, "x")
        ),
        Status::UNSUPPORTED_ACCESS
    );
    // A CAT other than the Administrator CAT does not do either.
    let other = case_with_cats(&mut t.w, t.a, &[0x0042_0001]);
    assert_eq!(
        t.w.read(t.a, other, ID, attr::NODE_LIST),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    // Once the Administrator group's CAT version moves past the NOC's,
    // the old version no longer admits; the new one does.
    let s = case_with_cats(&mut t.w, t.a, &[ADMIN_CAT]);
    t.s = s;
    let u = client::GroupUpdate {
        cat_version: Some(2),
        ..Default::default()
    };
    assert_eq!(
        t.invoke(cmd::UPDATE_GROUP, client::update_group(0x0F01, &u)),
        Status::SUCCESS
    );
    assert_eq!(t.read(attr::NODE_LIST), Err(Status::UNSUPPORTED_ACCESS));
    t.s = case_with_cats(&mut t.w, t.a, &[0xFFFF_0002]);
    assert!(t.read(attr::NODE_LIST).is_ok());
    // The node stops anchoring the fabric: not accessible any more.
    assert!(t.ds(|d| d.leave(f)));
    assert_eq!(t.read(attr::NODE_LIST), Err(Status::UNSUPPORTED_ACCESS));
}

// A formation with the wrong IPK identifier or CAT groups is refused.
// req: CORE-11.24.6.5-002, CORE-11.24.6.6-002
#[test]
fn formation_needs_ipk_and_cat_groups() {
    let mut t = unformed(None);
    let f = t.fabric;
    let mut bad = formation();
    bad.ipk.id = 3;
    assert_eq!(t.ds(|d| d.form(f, bad)), Err(jf::FormError::Invalid));
    let mut bad = formation();
    bad.anchor_group.cat = Some(0x0042);
    assert_eq!(t.ds(|d| d.form(f, bad)), Err(jf::FormError::Invalid));
    let mut bad = formation();
    bad.administrator_group.key_set = Some(1);
    assert_eq!(t.ds(|d| d.form(f, bad)), Err(jf::FormError::Invalid));
    assert_eq!(t.ds(|d| d.form(f, formation())), Ok(()));
}

// The attributes of a formed Datastore: the anchor, the IPK, the CAT
// groups, the Anchor Administrator at index 0, and Status; the Status
// moves as the application says.
// req: CORE-11.24.6.1-001, CORE-11.24.6.2-001, CORE-11.24.6.3-001, CORE-11.24.6.5-001, CORE-11.24.6.5-002, CORE-11.24.6.6-001, CORE-11.24.6.6-002, CORE-11.24.6.7-001, CORE-11.24.6.8-001, CORE-11.24.6.8-002, CORE-11.24.6.9-001, CORE-11.24.6.9-002, CORE-11.24.5.2-001, CORE-11.24.5.2-002, CORE-11.24.5.2-003
#[test]
fn attributes_of_a_formed_datastore() {
    let mut t = setup();
    let v = t.view();
    let f = formation();
    assert_eq!(v.anchor_root_ca, rcac());
    assert_eq!(v.anchor_node, ANCHOR_NODE);
    assert_eq!(v.anchor_vendor, 0xFFF1);
    assert_eq!(v.name, "Home");
    assert_eq!(v.key_sets, vec![ipk()]);
    assert_eq!(v.groups, vec![f.administrator_group, f.anchor_group]);
    assert!(v.nodes.is_empty());
    assert_eq!(v.admins, vec![anchor()]);
    assert_eq!(v.status.state, DatastoreState::Committed);
    assert!(v.endpoint_groups.is_empty() && v.bindings.is_empty());
    assert!(v.node_key_sets.is_empty() && v.acls.is_empty() && v.endpoints.is_empty());
    let fab = t.fabric;
    for state in [
        DatastoreState::DeletePending,
        DatastoreState::Pending,
        DatastoreState::Committed,
    ] {
        assert!(t.ds(|d| d.set_status(fab, state)));
        let s = t.view().status;
        assert_eq!((s.state, s.failure_code), (state, 0));
    }
    // Status is never CommitFailed: only the three states above.
    assert!(t.ds(|d| !d.set_status(fab, DatastoreState::CommitFailed)));
    assert_eq!(t.view().status.state, DatastoreState::Committed);
    assert!(t.ds(|d| d.set_name(fab, "Holiday home")));
    assert_eq!(t.view().name, "Holiday home");
}

// ----- key sets ---------------------------------------------------------------------

// AddKeySet, UpdateKeySet and RemoveKeySet with their errors; the IPK
// stays, and a key set some node still holds cannot go.
// req: CORE-11.24.7.1-001, CORE-11.24.7.1-002, CORE-11.24.7.1-003, CORE-11.24.7.1-004, CORE-11.24.7.2-001, CORE-11.24.7.2-002, CORE-11.24.7.2-003, CORE-11.24.7.2-004, CORE-11.24.7.3-001, CORE-11.24.7.3-002, CORE-11.24.7.3-003, CORE-11.24.7.3-004, CORE-11.24.7.3-005, CORE-11.24.7.3-006, CORE-11.24.6.12-001
#[test]
fn key_set_commands() {
    let mut t = setup();
    let k = key_set(7, 0x10);
    assert_eq!(
        t.invoke(cmd::ADD_KEY_SET, client::add_key_set(&k)),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(cmd::ADD_KEY_SET, client::add_key_set(&k)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.view().key_sets, vec![ipk(), k]);
    let k2 = key_set(7, 0x20);
    assert_eq!(
        t.invoke(cmd::UPDATE_KEY_SET, client::update_key_set(&k2)),
        Status::SUCCESS
    );
    assert_eq!(t.view().key_sets[1], k2);
    assert_eq!(
        t.invoke(cmd::UPDATE_KEY_SET, client::update_key_set(&key_set(9, 1))),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_KEY_SET, client::remove_key_set(0)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_KEY_SET, client::remove_key_set(9)),
        Status::NOT_FOUND
    );
    // A node holding key set 7: it cannot go.
    let mut c = device_contents();
    c.key_sets = vec![0, 7];
    t.add_node(DEVICE, c);
    let v = t.view();
    assert!(v.node_key_sets.iter().any(|e| e.node == DEVICE
        && e.key_set == 7
        && e.status.state == DatastoreState::Committed));
    assert_eq!(
        t.invoke(cmd::REMOVE_KEY_SET, client::remove_key_set(7)),
        Status::CONSTRAINT_ERROR
    );
    // Gone from the node: it can.
    t.refresh(DEVICE, device_contents());
    assert!(!t.view().node_key_sets.iter().any(|e| e.key_set == 7));
    assert_eq!(
        t.invoke(cmd::REMOVE_KEY_SET, client::remove_key_set(7)),
        Status::SUCCESS
    );
    assert_eq!(t.view().key_sets, vec![ipk()]);
}

// ----- groups ---------------------------------------------------------------------

// AddGroup with its checks: unique GroupID, GroupCAT in the general range
// and never the Administrator or Anchor CAT, a version exactly with a CAT,
// no key set for an Administer or Manage group.
// req: CORE-11.24.7.4-001, CORE-11.24.7.4-002, CORE-11.24.7.4-003, CORE-11.24.7.4-004, CORE-11.24.7.4-005, CORE-11.24.7.4-006, CORE-11.24.7.4-007, CORE-11.24.7.4-008, CORE-11.24.7.4-009, CORE-11.24.7.4-010, CORE-11.24.7.4-011, CORE-11.24.5.5-001, CORE-11.24.5.5-002
#[test]
fn add_group() {
    let mut t = setup();
    assert_eq!(
        t.invoke(cmd::ADD_KEY_SET, client::add_key_set(&key_set(5, 1))),
        Status::SUCCESS
    );
    let g = group(0x10, Some(5), Some(0x0042), Some(3));
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&g)),
        Status::SUCCESS
    );
    assert_eq!(t.view().groups[2], g);
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&g)),
        Status::CONSTRAINT_ERROR
    );
    let bad = [
        group(0x11, None, Some(jf::ADMINISTRATOR_CAT), Some(1)),
        group(0x11, None, Some(jf::ANCHOR_CAT), Some(1)),
        group(0x11, None, Some(0), Some(1)),
        group(0x11, None, Some(0xF000), Some(1)),
        group(0x11, None, Some(0x42), None),
        group(0x11, None, None, Some(1)),
        GroupEntry {
            permission: AclPrivilege::Manage,
            ..group(0x11, Some(5), None, None)
        },
        GroupEntry {
            permission: AclPrivilege::Administer,
            ..group(0x11, Some(5), None, None)
        },
    ];
    for b in bad {
        assert_eq!(
            t.invoke(cmd::ADD_GROUP, client::add_group(&b)),
            Status::CONSTRAINT_ERROR,
            "{b:?}"
        );
    }
    // A key set the Datastore does not have.
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP,
            client::add_group(&group(0x11, Some(6), None, None))
        ),
        Status::NOT_FOUND
    );
    // GroupKeySetID 0 is the IPK's and out of range.
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP,
            client::add_group(&group(0x11, Some(0), None, None))
        ),
        Status::CONSTRAINT_ERROR
    );
    let manage = GroupEntry {
        permission: AclPrivilege::Manage,
        ..group(0x12, None, Some(0x43), Some(1))
    };
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&manage)),
        Status::SUCCESS
    );
    assert_eq!(t.view().groups.len(), 4);
}

// UpdateGroup: null fields stay, the CAT rules hold, the Administrator and
// Anchor groups keep their CATs; RemoveGroup refuses those two, an unknown
// group, and a group with members.
// req: CORE-11.24.7.5-001, CORE-11.24.7.5-002, CORE-11.24.7.5-003, CORE-11.24.7.5-004, CORE-11.24.7.5-005, CORE-11.24.7.5-006, CORE-11.24.7.5-007, CORE-11.24.7.5-008, CORE-11.24.7.5-009, CORE-11.24.7.5-010, CORE-11.24.7.5-011, CORE-11.24.7.5-012, CORE-11.24.7.6-001, CORE-11.24.7.6-002, CORE-11.24.7.6-003, CORE-11.24.7.6-004, CORE-11.24.7.6-005, CORE-11.24.7.6-006
#[test]
fn update_and_remove_group() {
    use client::GroupUpdate;
    let mut t = setup();
    let g = group(0x10, None, Some(0x0042), Some(1));
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&g)),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(
            cmd::UPDATE_GROUP,
            client::update_group(0x99, &GroupUpdate::default())
        ),
        Status::NOT_FOUND
    );
    // Everything null: nothing changes.
    assert_eq!(
        t.invoke(
            cmd::UPDATE_GROUP,
            client::update_group(0x10, &GroupUpdate::default())
        ),
        Status::SUCCESS
    );
    assert_eq!(t.view().groups[2], g);
    let u = GroupUpdate {
        name: Some("Lights".into()),
        cat_version: Some(2),
        permission: Some(AclPrivilege::View),
        ..Default::default()
    };
    assert_eq!(
        t.invoke(cmd::UPDATE_GROUP, client::update_group(0x10, &u)),
        Status::SUCCESS
    );
    let v = t.view();
    assert_eq!(v.groups[2].name, "Lights");
    assert_eq!(v.groups[2].cat, Some(0x0042));
    assert_eq!(v.groups[2].cat_version, Some(2));
    assert_eq!(v.groups[2].permission, AclPrivilege::View);
    for (gid, u) in [
        // Not to the Administrator or Anchor CAT.
        (
            0x10,
            GroupUpdate {
                cat: Some(jf::ADMINISTRATOR_CAT),
                ..Default::default()
            },
        ),
        (
            0x10,
            GroupUpdate {
                cat: Some(jf::ANCHOR_CAT),
                ..Default::default()
            },
        ),
        (
            0x10,
            GroupUpdate {
                cat: Some(0xF123),
                ..Default::default()
            },
        ),
        // Not the CAT of the Administrator or Anchor group.
        (
            0x0F01,
            GroupUpdate {
                cat: Some(0x0050),
                ..Default::default()
            },
        ),
        (
            0x0F02,
            GroupUpdate {
                cat: Some(0x0050),
                ..Default::default()
            },
        ),
        // No key set for an Administer group.
        (
            0x10,
            GroupUpdate {
                permission: Some(AclPrivilege::Administer),
                key_set: Some(0),
                ..Default::default()
            },
        ),
        // 65535 is past the entry's range.
        (
            0x10,
            GroupUpdate {
                cat_version: Some(65535),
                ..Default::default()
            },
        ),
    ] {
        assert_ne!(
            t.invoke(cmd::UPDATE_GROUP, client::update_group(gid, &u)),
            Status::SUCCESS,
            "{gid:#x} {u:?}"
        );
    }
    assert_eq!(t.view().groups[2].cat, Some(0x0042));
    assert_eq!(
        t.invoke(cmd::REMOVE_GROUP, client::remove_group(0x0F01)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_GROUP, client::remove_group(0x0F02)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_GROUP, client::remove_group(0x77)),
        Status::NOT_FOUND
    );
    // A member: the group stays until the membership is being removed.
    t.add_node(DEVICE, device_contents());
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
            client::add_group_id_to_endpoint_for_node(DEVICE, 1, 0x10)
        ),
        Status::SUCCESS
    );
    t.answer_all(Ok(()));
    assert_eq!(
        t.invoke(cmd::REMOVE_GROUP, client::remove_group(0x10)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.invoke(
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
            client::remove_group_id_from_endpoint_for_node(DEVICE, 1, 0x10)
        ),
        Status::SUCCESS
    );
    // DeletePending: the group may go.
    assert_eq!(
        t.view().endpoint_groups[0].status.state,
        DatastoreState::DeletePending
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_GROUP, client::remove_group(0x10)),
        Status::SUCCESS
    );
    assert_eq!(t.view().groups.len(), 2);
}

// ----- administrators --------------------------------------------------------------

// AddAdmin, UpdateAdmin and RemoveAdmin; the Anchor Administrator keeps
// index 0, the others follow it.
// req: CORE-11.24.7.7-001, CORE-11.24.7.7-002, CORE-11.24.7.7-003, CORE-11.24.7.7-004, CORE-11.24.7.7-005, CORE-11.24.7.7-006, CORE-11.24.7.7-007, CORE-11.24.7.8-001, CORE-11.24.7.8-002, CORE-11.24.7.8-003, CORE-11.24.7.8-004, CORE-11.24.7.8-005, CORE-11.24.7.8-006, CORE-11.24.7.9-001, CORE-11.24.7.9-002, CORE-11.24.7.9-003, CORE-11.24.7.9-004, CORE-11.24.6.8-001, CORE-11.24.6.8-002, CORE-11.24.6.8-003, CORE-11.24.4.7-001
#[test]
fn administrators() {
    let mut t = setup();
    let other = AdminEntry {
        node: 0xB0B0,
        name: "Other ecosystem".into(),
        vendor_id: 0xFFF2,
        icac: vec![1, 2, 3],
    };
    assert_eq!(
        t.invoke(cmd::ADD_ADMIN, client::add_admin(&other)),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(cmd::ADD_ADMIN, client::add_admin(&other)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(t.view().admins, vec![anchor(), other.clone()]);
    assert_eq!(
        t.invoke(
            cmd::UPDATE_ADMIN,
            client::update_admin(0xB0B0, Some("B"), None)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(
            cmd::UPDATE_ADMIN,
            client::update_admin(0xB0B0, None, Some(&[9]))
        ),
        Status::SUCCESS
    );
    let v = t.view();
    assert_eq!(v.admins[1].name, "B");
    assert_eq!(v.admins[1].icac, vec![9]);
    assert_eq!(v.admins[1].vendor_id, 0xFFF2);
    assert_eq!(
        t.invoke(
            cmd::UPDATE_ADMIN,
            client::update_admin(0xC0C0, Some("C"), None)
        ),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_ADMIN, client::remove_admin(0xC0C0)),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_ADMIN, client::remove_admin(ANCHOR_NODE)),
        Status::CONSTRAINT_ERROR
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_ADMIN, client::remove_admin(0xB0B0)),
        Status::SUCCESS
    );
    assert_eq!(t.view().admins, vec![anchor()]);
}

// A full list: RESOURCE_EXHAUSTED, and the application is told so it can
// tell the user, who may purge nodes.
// req: CORE-11.24.4-003
#[test]
fn full_lists() {
    let mut t = setup();
    for n in 1..jf::MAX_ADMINS as u64 {
        let a = AdminEntry {
            node: 0x1000 + n,
            name: String::new(),
            vendor_id: 1,
            icac: vec![],
        };
        assert_eq!(
            t.invoke(cmd::ADD_ADMIN, client::add_admin(&a)),
            Status::SUCCESS
        );
    }
    let a = AdminEntry {
        node: 0x2000,
        name: String::new(),
        vendor_id: 1,
        icac: vec![],
    };
    assert_eq!(
        t.invoke(cmd::ADD_ADMIN, client::add_admin(&a)),
        Status::RESOURCE_EXHAUSTED
    );
    let f = t.fabric;
    assert!(t.requests().contains(&DatastoreRequest::Full {
        fabric: f,
        attribute: attr::ADMIN_LIST
    }));
    // The user purges: a node goes, as a local administrator would remove it.
    assert_eq!(
        t.ds(|d| d.command(
            f,
            cmd::ADD_PENDING_NODE,
            &client::add_pending_node(DEVICE, "old")
        )),
        Ok(())
    );
    assert_eq!(
        t.ds(|d| d.command(f, cmd::REMOVE_NODE, &client::remove_node(DEVICE))),
        Ok(())
    );
    assert!(t.view().nodes.is_empty());
}

// ----- nodes ------------------------------------------------------------------------

// A node's life in the Datastore: AddPendingNode while commissioning,
// RefreshNode once it is done, which reads the node and commits it;
// UpdateNode, UpdateEndpointForNode and RemoveNode, with their errors.
// req: CORE-11.24.7.10-001, CORE-11.24.7.10-002, CORE-11.24.7.10-003, CORE-11.24.7.10-004, CORE-11.24.7.10-005, CORE-11.24.7.11-001, CORE-11.24.7.11-002, CORE-11.24.7.11-003, CORE-11.24.7.11-004, CORE-11.24.7.12-001, CORE-11.24.7.12-002, CORE-11.24.7.12-003, CORE-11.24.7.12-004, CORE-11.24.7.12-005, CORE-11.24.7.13-001, CORE-11.24.7.13-002, CORE-11.24.7.13-003, CORE-11.24.7.13-004, CORE-11.24.7.14-001, CORE-11.24.7.14-002, CORE-11.24.7.14-003, CORE-11.24.7.14-004, CORE-11.24.7.14-005, CORE-11.24.7.14-006, CORE-11.24.5.14-001, CORE-11.24.5.9-001, CORE-11.24.6.7-001, CORE-11.24.6.10-001, CORE-11.24.6.11-001, CORE-11.24.6.12-001, CORE-11.24.6.13-001, CORE-11.24.6.14-001, CORE-11.24.5.2-001, CORE-11.24.5.2-002
#[test]
fn node_lifecycle() {
    let mut t = setup();
    assert_eq!(
        t.invoke(cmd::REFRESH_NODE, client::refresh_node(DEVICE)),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(
            cmd::ADD_PENDING_NODE,
            client::add_pending_node(DEVICE, "Lamp")
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(
            cmd::ADD_PENDING_NODE,
            client::add_pending_node(DEVICE, "Lamp")
        ),
        Status::CONSTRAINT_ERROR
    );
    let v = t.view();
    assert_eq!(v.nodes.len(), 1);
    assert_eq!(v.nodes[0].name, "Lamp");
    assert_eq!(state_of(&v, DEVICE), DatastoreState::Pending);
    // Subscribed, an administrator hears of the commit.
    let sub =
        t.w.subscribe_attributes(
            t.a,
            t.s,
            vec![AttributePath::new(0, ID, attr::NODE_LIST)],
            60,
        )
        .expect("subscription");
    let _ = sub;
    t.w.take_attribute_reports(t.a);
    let acl0 = acl(
        AclPrivilege::Administer,
        &[jf::cat_subject(jf::ADMINISTRATOR_CAT, 1)],
    );
    let contents = NodeContents {
        endpoints: vec![1, 2],
        groups: vec![(1, 0x30)],
        bindings: vec![(2, unicast(0xB0B, 1, Some(6)))],
        key_sets: vec![0],
        acl: vec![acl0.clone()],
    };
    assert_eq!(
        t.invoke(cmd::REFRESH_NODE, client::refresh_node(DEVICE)),
        Status::SUCCESS
    );
    // A second refresh while the first runs.
    assert_eq!(
        t.invoke(cmd::REFRESH_NODE, client::refresh_node(DEVICE)),
        Status::BUSY
    );
    let ops = t.ops();
    let [(id, DEVICE, NodeOp::Read)] = ops.as_slice() else {
        panic!("{ops:?}")
    };
    let id = *id;
    assert!(t.ds(|d| d.read_completed(id, Ok(contents))));
    assert!(t.ops().is_empty());
    t.w.advance(Duration::from_secs(1));
    let reports = t.w.take_attribute_reports(t.a);
    assert!(
        reports
            .iter()
            .flatten()
            .any(|(p, _)| p.attribute == Some(attr::NODE_LIST))
    );
    let v = t.view();
    assert_eq!(state_of(&v, DEVICE), DatastoreState::Committed);
    let ts = v.nodes[0].status.update_timestamp;
    assert_ne!(ts, 0);
    let eps: Vec<_> = v.endpoints.iter().map(|e| (e.node, e.endpoint)).collect();
    assert_eq!(eps, vec![(DEVICE, 1), (DEVICE, 2)]);
    assert_eq!(v.endpoint_groups.len(), 1);
    assert_eq!(
        (v.endpoint_groups[0].endpoint, v.endpoint_groups[0].group),
        (1, 0x30)
    );
    assert_eq!(v.bindings.len(), 1);
    assert_eq!(v.bindings[0].binding, unicast(0xB0B, 1, Some(6)));
    assert_eq!(v.node_key_sets.len(), 1);
    assert_eq!(v.acls.len(), 1);
    assert_eq!(v.acls[0].entry, acl0);
    for e in &v.endpoint_groups {
        assert_eq!(e.status.state, DatastoreState::Committed);
    }
    // Names.
    assert_eq!(
        t.invoke(cmd::UPDATE_NODE, client::update_node(DEVICE, "Desk lamp")),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(cmd::UPDATE_NODE, client::update_node(0x99, "x")),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(
            cmd::UPDATE_ENDPOINT_FOR_NODE,
            client::update_endpoint_for_node(DEVICE, 2, "Plug")
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(
            cmd::UPDATE_ENDPOINT_FOR_NODE,
            client::update_endpoint_for_node(DEVICE, 9, "x")
        ),
        Status::NOT_FOUND
    );
    let v = t.view();
    assert_eq!(v.nodes[0].name, "Desk lamp");
    assert_eq!(v.endpoints[1].name, "Plug");
    // An endpoint gone from the node goes from the Datastore with what
    // was kept of it.
    t.refresh(
        DEVICE,
        NodeContents {
            endpoints: vec![1],
            groups: vec![(1, 0x30)],
            bindings: vec![],
            key_sets: vec![0],
            acl: vec![acl0],
        },
    );
    let v = t.view();
    assert_eq!(v.endpoints.len(), 1);
    assert!(v.bindings.is_empty());
    // Removing the node: its access first, then the node.
    let list_id = v.acls[0].list_id;
    assert_eq!(
        t.invoke(
            cmd::REMOVE_ACL_FROM_NODE,
            client::remove_acl_from_node(DEVICE, list_id)
        ),
        Status::SUCCESS
    );
    t.answer_all(Ok(()));
    assert!(t.view().acls.is_empty());
    assert_eq!(
        t.invoke(cmd::REMOVE_NODE, client::remove_node(0x99)),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(cmd::REMOVE_NODE, client::remove_node(DEVICE)),
        Status::SUCCESS
    );
    let v = t.view();
    assert!(v.nodes.is_empty() && v.endpoints.is_empty() && v.endpoint_groups.is_empty());
    assert!(v.node_key_sets.is_empty());
}

// A node the refresh cannot read: CommitFailed with the code.
// req: CORE-11.24.5.2-001, CORE-11.24.5.2-003, CORE-11.24.5.14-001
#[test]
fn refresh_of_an_unreachable_node() {
    let mut t = setup();
    assert_eq!(
        t.invoke(cmd::ADD_PENDING_NODE, client::add_pending_node(DEVICE, "x")),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(cmd::REFRESH_NODE, client::refresh_node(DEVICE)),
        Status::SUCCESS
    );
    let ops = t.ops();
    let id = ops[0].0;
    assert!(t.ds(|d| d.read_completed(id, Err(Status::TIMEOUT))));
    let v = t.view();
    assert_eq!(v.nodes[0].status.state, DatastoreState::CommitFailed);
    assert_eq!(v.nodes[0].status.failure_code, Status::TIMEOUT.0);
    // Answered twice: the second is not awaited.
    assert!(!t.ds(|d| d.read_completed(id, Err(Status::TIMEOUT))));
}

// ----- group membership ---------------------------------------------------------------

// AddGroupIDToEndpointForNode gives the node the group's key set and the
// membership, each Pending until the node has it; RemoveGroupIDFromEndpointForNode
// takes both back, DeletePending until the node has done it.
// req: CORE-11.24.7.15-001, CORE-11.24.7.15-002, CORE-11.24.7.15-003, CORE-11.24.7.15-004, CORE-11.24.7.15-005, CORE-11.24.7.15-006, CORE-11.24.7.15-007, CORE-11.24.7.15-008, CORE-11.24.7.15-009, CORE-11.24.7.15-010, CORE-11.24.7.16-001, CORE-11.24.7.16-002, CORE-11.24.7.16-003, CORE-11.24.7.16-004, CORE-11.24.7.16-005, CORE-11.24.7.16-006, CORE-11.24.7.16-007, CORE-11.24.7.16-008, CORE-11.24.4.4-001, CORE-11.24.4.5-003, CORE-11.24.4.6-001, CORE-11.24.6.10-001
#[test]
fn group_membership() {
    let mut t = setup();
    let ks = key_set(4, 0x40);
    assert_eq!(
        t.invoke(cmd::ADD_KEY_SET, client::add_key_set(&ks)),
        Status::SUCCESS
    );
    let g = group(0x20, Some(4), None, None);
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&g)),
        Status::SUCCESS
    );
    t.add_node(DEVICE, device_contents());
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
            client::add_group_id_to_endpoint_for_node(DEVICE, 7, 0x20)
        ),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
            client::add_group_id_to_endpoint_for_node(DEVICE, 1, 0x20)
        ),
        Status::SUCCESS
    );
    let v = t.view();
    let k = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    assert_eq!(k.status.state, DatastoreState::Pending);
    assert_eq!(v.endpoint_groups[0].status.state, DatastoreState::Pending);
    let ops = t.ops();
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].2, NodeOp::WriteKeySet(ks));
    assert_eq!(
        ops[1].2,
        NodeOp::AddGroup {
            endpoint: 1,
            group: 0x20,
            name: g.name.clone(),
            key_set: Some(4)
        }
    );
    // The key set does not reach the node; the membership fails.
    t.answer(ops[0].0, Err(Status::TIMEOUT));
    t.answer(ops[1].0, Err(Status::RESOURCE_EXHAUSTED));
    let v = t.view();
    let k = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    assert_eq!(k.status.state, DatastoreState::Pending);
    let m = v.endpoint_groups[0].status;
    assert_eq!(m.state, DatastoreState::CommitFailed);
    assert_eq!(m.failure_code, Status::RESOURCE_EXHAUSTED.0);
    // Asked again: the failed membership is Pending again and sent again;
    // the key set, still Pending, waits for a refresh.
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
            client::add_group_id_to_endpoint_for_node(DEVICE, 1, 0x20)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.view().endpoint_groups[0].status.state,
        DatastoreState::Pending
    );
    let ops = t.ops();
    assert_eq!(ops.len(), 1);
    assert!(matches!(ops[0].2, NodeOp::AddGroup { endpoint: 1, .. }));
    t.answer(ops[0].0, Ok(()));
    // Already there: nothing more to do.
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
            client::add_group_id_to_endpoint_for_node(DEVICE, 1, 0x20)
        ),
        Status::SUCCESS
    );
    assert!(t.ops().is_empty());
    // A second endpoint shares the key set.
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
            client::add_group_id_to_endpoint_for_node(DEVICE, 2, 0x20)
        ),
        Status::SUCCESS
    );
    t.answer_all(Ok(()));
    t.refresh(
        DEVICE,
        NodeContents {
            groups: vec![(2, 0x20)],
            ..device_contents()
        },
    );
    t.answer_all(Ok(()));
    let v = t.view();
    assert!(
        v.endpoint_groups
            .iter()
            .all(|e| e.status.state == DatastoreState::Committed)
    );
    assert_eq!(v.endpoint_groups.len(), 2);
    // Out of the group on endpoint 1: the key set stays for endpoint 2.
    assert_eq!(
        t.invoke(
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
            client::remove_group_id_from_endpoint_for_node(DEVICE, 9, 0x20)
        ),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
            client::remove_group_id_from_endpoint_for_node(DEVICE, 1, 0x20)
        ),
        Status::SUCCESS
    );
    let ops = t.ops();
    assert_eq!(
        ops.iter().map(|o| o.2.clone()).collect::<Vec<_>>(),
        vec![NodeOp::RemoveGroup {
            endpoint: 1,
            group: 0x20
        }]
    );
    // Not done yet: it stays DeletePending.
    t.answer(ops[0].0, Err(Status::BUSY));
    let v = t.view();
    let e = v.endpoint_groups.iter().find(|e| e.endpoint == 1).unwrap();
    assert_eq!(e.status.state, DatastoreState::DeletePending);
    // A refresh carries it out.
    t.refresh(
        DEVICE,
        NodeContents {
            groups: vec![(1, 0x20), (2, 0x20)],
            key_sets: vec![0, 4],
            ..device_contents()
        },
    );
    t.answer_all(Ok(()));
    let v = t.view();
    assert_eq!(v.endpoint_groups.len(), 1);
    // Out of the group on endpoint 2 too: the key set goes as well.
    assert_eq!(
        t.invoke(
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
            client::remove_group_id_from_endpoint_for_node(DEVICE, 2, 0x20)
        ),
        Status::SUCCESS
    );
    let ops = t.ops();
    let kinds: Vec<_> = ops.iter().map(|o| o.2.clone()).collect();
    assert!(kinds.contains(&NodeOp::RemoveKeySet(4)), "{kinds:?}");
    let v = t.view();
    let k = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    assert_eq!(k.status.state, DatastoreState::DeletePending);
    for (id, _, op) in ops {
        if op == NodeOp::RemoveKeySet(4) {
            t.answer(id, Err(Status::FAILURE));
        } else {
            t.answer(id, Ok(()));
        }
    }
    let v = t.view();
    assert!(v.endpoint_groups.is_empty());
    let k = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    assert_eq!(k.status.state, DatastoreState::CommitFailed);
}

// ----- bindings -------------------------------------------------------------------------

// AddBindingToEndpointForNode and RemoveBindingFromEndpointForNode: the
// target's shape, the endpoint, the ListID, and the states.
// req: CORE-11.24.7.17-001, CORE-11.24.7.17-002, CORE-11.24.7.17-003, CORE-11.24.7.17-004, CORE-11.24.7.17-005, CORE-11.24.7.17-006, CORE-11.24.7.17-007, CORE-11.24.7.17-008, CORE-11.24.7.18-001, CORE-11.24.7.18-002, CORE-11.24.7.18-003, CORE-11.24.7.18-004, CORE-11.24.7.18-005, CORE-11.24.7.18-006, CORE-11.24.7.18-007, CORE-11.24.5.6-001, CORE-11.24.5.6-002, CORE-11.24.5.6-003, CORE-11.24.5.6-005, CORE-11.24.4.4-003, CORE-11.24.4.5-002, CORE-11.24.4.6-001, CORE-11.24.6.11-001
#[test]
fn bindings() {
    let mut t = setup();
    t.add_node(DEVICE, device_contents());
    let add = |b: &BindingTarget, ep: u16| client::add_binding_to_endpoint_for_node(DEVICE, ep, b);
    for bad in [
        // An endpoint without its node.
        BindingTarget {
            node: None,
            group: None,
            endpoint: Some(1),
            cluster: None,
        },
        // An endpoint and a group.
        BindingTarget {
            node: Some(5),
            group: Some(3),
            endpoint: Some(1),
            cluster: None,
        },
    ] {
        let st = t.invoke(cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE, add(&bad, 1));
        assert!(
            st == Status::CONSTRAINT_ERROR || st == Status::INVALID_COMMAND,
            "{bad:?}: {st:?}"
        );
    }
    let to_group = BindingTarget {
        node: None,
        group: Some(0x20),
        endpoint: None,
        cluster: Some(8),
    };
    assert_eq!(
        t.invoke(cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE, add(&to_group, 9)),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE, add(&to_group, 1)),
        Status::SUCCESS
    );
    let to_node = unicast(0xB0B, 3, Some(6));
    assert_eq!(
        t.invoke(cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE, add(&to_node, 1)),
        Status::SUCCESS
    );
    // The same binding again: nothing new.
    assert_eq!(
        t.invoke(cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE, add(&to_node, 1)),
        Status::SUCCESS
    );
    let v = t.view();
    assert_eq!(v.bindings.len(), 2);
    assert_ne!(v.bindings[0].list_id, v.bindings[1].list_id);
    assert!(
        v.bindings
            .iter()
            .all(|b| b.status.state == DatastoreState::Pending)
    );
    let ops = t.ops();
    assert_eq!(
        ops.iter().map(|o| o.2.clone()).collect::<Vec<_>>(),
        vec![
            NodeOp::AddBinding {
                endpoint: 1,
                binding: to_group
            },
            NodeOp::AddBinding {
                endpoint: 1,
                binding: to_node
            },
        ]
    );
    t.answer(ops[0].0, Ok(()));
    t.answer(ops[1].0, Err(Status::CONSTRAINT_ERROR));
    let v = t.view();
    assert_eq!(v.bindings[0].status.state, DatastoreState::Committed);
    assert_eq!(v.bindings[1].status.state, DatastoreState::CommitFailed);
    assert_eq!(
        v.bindings[1].status.failure_code,
        Status::CONSTRAINT_ERROR.0
    );
    let list_id = v.bindings[0].list_id;
    let remove = |l: u16, ep: u16| client::remove_binding_from_endpoint_for_node(DEVICE, ep, l);
    assert_eq!(
        t.invoke(
            cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE,
            remove(list_id, 2)
        ),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(
            cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE,
            remove(list_id, 1)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.view().bindings[0].status.state,
        DatastoreState::DeletePending
    );
    let ops = t.ops();
    assert_eq!(
        ops[0].2,
        NodeOp::RemoveBinding {
            endpoint: 1,
            binding: to_group
        }
    );
    t.answer(ops[0].0, Err(Status::TIMEOUT));
    assert_eq!(
        t.view().bindings[0].status.state,
        DatastoreState::CommitFailed
    );
    // The refresh tries the removal again (TIMEOUT may pass), and gives
    // up the failed addition.
    t.refresh(
        DEVICE,
        NodeContents {
            bindings: vec![(1, to_group)],
            ..device_contents()
        },
    );
    let ops = t.ops();
    assert_eq!(
        ops.iter().map(|o| o.2.clone()).collect::<Vec<_>>(),
        vec![NodeOp::RemoveBinding {
            endpoint: 1,
            binding: to_group
        }]
    );
    assert_eq!(t.view().bindings.len(), 1);
    t.answer(ops[0].0, Ok(()));
    assert!(t.view().bindings.is_empty());
}

// ----- ACL entries ------------------------------------------------------------------------

// AddACLToNode and RemoveACLFromNode: access for a group goes to the node
// through the Datastore.
// req: CORE-11.24.7.19-001, CORE-11.24.7.19-002, CORE-11.24.7.19-003, CORE-11.24.7.19-004, CORE-11.24.7.19-005, CORE-11.24.7.19-006, CORE-11.24.7.19-007, CORE-11.24.7.20-001, CORE-11.24.7.20-002, CORE-11.24.7.20-003, CORE-11.24.7.20-004, CORE-11.24.7.20-005, CORE-11.24.7.20-006, CORE-11.24.4.4-002, CORE-11.24.4.5-001, CORE-11.24.4.9-001, CORE-11.24.6.13-001
#[test]
fn acl_entries() {
    let mut t = setup();
    let g = group(0x21, None, Some(0x0042), Some(1));
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&g)),
        Status::SUCCESS
    );
    let entry = acl(AclPrivilege::Operate, &[jf::cat_subject(0x0042, 1)]);
    assert_eq!(
        t.invoke(
            cmd::ADD_ACL_TO_NODE,
            client::add_acl_to_node(DEVICE, &entry)
        ),
        Status::NOT_FOUND
    );
    t.add_node(DEVICE, device_contents());
    assert_eq!(
        t.invoke(
            cmd::ADD_ACL_TO_NODE,
            client::add_acl_to_node(DEVICE, &entry)
        ),
        Status::SUCCESS
    );
    let v = t.view();
    assert_eq!(v.acls[0].status.state, DatastoreState::Pending);
    let ops = t.ops();
    assert_eq!(ops[0].2, NodeOp::AddAcl(entry.clone()));
    t.answer(ops[0].0, Err(Status::BUSY));
    let v = t.view();
    assert_eq!(v.acls[0].status.state, DatastoreState::CommitFailed);
    assert_eq!(v.acls[0].status.failure_code, Status::BUSY.0);
    // The same entry again: Pending again.
    assert_eq!(
        t.invoke(
            cmd::ADD_ACL_TO_NODE,
            client::add_acl_to_node(DEVICE, &entry)
        ),
        Status::SUCCESS
    );
    t.answer_all(Ok(()));
    let v = t.view();
    assert_eq!(v.acls.len(), 1);
    assert_eq!(v.acls[0].status.state, DatastoreState::Committed);
    let list_id = v.acls[0].list_id;
    assert_eq!(
        t.invoke(
            cmd::REMOVE_ACL_FROM_NODE,
            client::remove_acl_from_node(0x99, list_id)
        ),
        Status::NOT_FOUND
    );
    assert_eq!(
        t.invoke(
            cmd::REMOVE_ACL_FROM_NODE,
            client::remove_acl_from_node(DEVICE, list_id)
        ),
        Status::SUCCESS
    );
    assert_eq!(t.view().acls[0].status.state, DatastoreState::DeletePending);
    let ops = t.ops();
    assert_eq!(ops[0].2, NodeOp::RemoveAcl(entry));
    t.answer(ops[0].0, Err(Status::TIMEOUT));
    assert_eq!(t.view().acls[0].status.state, DatastoreState::CommitFailed);
    assert_eq!(
        t.invoke(
            cmd::REMOVE_ACL_FROM_NODE,
            client::remove_acl_from_node(DEVICE, list_id)
        ),
        Status::SUCCESS
    );
    t.answer_all(Ok(()));
    assert!(t.view().acls.is_empty());
}

// ----- changes to groups and key sets reach the members ---------------------------------

/// A node in group 0x20 (key set 4, CAT 0x42 version 1) on endpoint 1,
/// with an ACL entry for the group's CAT, all committed.
fn member() -> (T, AccessControlEntry) {
    let mut t = setup();
    for k in [key_set(4, 0x40), key_set(5, 0x50)] {
        assert_eq!(
            t.invoke(cmd::ADD_KEY_SET, client::add_key_set(&k)),
            Status::SUCCESS
        );
    }
    let g = group(0x20, Some(4), Some(0x42), Some(1));
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&g)),
        Status::SUCCESS
    );
    t.add_node(DEVICE, device_contents());
    let entry = acl(AclPrivilege::Operate, &[jf::cat_subject(0x42, 1)]);
    assert_eq!(
        t.invoke(
            cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
            client::add_group_id_to_endpoint_for_node(DEVICE, 1, 0x20)
        ),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(
            cmd::ADD_ACL_TO_NODE,
            client::add_acl_to_node(DEVICE, &entry)
        ),
        Status::SUCCESS
    );
    t.answer_all(Ok(()));
    (t, entry)
}

// UpdateKeySet sends the new keys to every node holding the key set; a
// node that does not take them is CommitFailed, and a later refresh
// sends them again.
// req: CORE-11.24.7.2-003, CORE-11.24.7.2-005, CORE-11.24.7.11-013, CORE-11.24.7.11-015
#[test]
fn update_key_set_reaches_holders() {
    let (mut t, _) = member();
    let k = key_set(4, 0x44);
    assert_eq!(
        t.invoke(cmd::UPDATE_KEY_SET, client::update_key_set(&k)),
        Status::SUCCESS
    );
    let v = t.view();
    let e = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    assert_eq!(e.status.state, DatastoreState::Pending);
    let ops = t.ops();
    assert_eq!(ops.len(), 1);
    assert_eq!((ops[0].1, &ops[0].2), (DEVICE, &NodeOp::WriteKeySet(k)));
    t.answer(ops[0].0, Err(Status::TIMEOUT));
    let v = t.view();
    let e = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    assert_eq!(e.status.state, DatastoreState::CommitFailed);
    assert_eq!(e.status.failure_code, Status::TIMEOUT.0);
    t.refresh(
        DEVICE,
        NodeContents {
            groups: vec![(1, 0x20)],
            key_sets: vec![0, 4],
            ..device_contents()
        },
    );
    let ops = t.ops();
    assert_eq!(
        ops.iter().map(|o| o.2.clone()).collect::<Vec<_>>(),
        vec![NodeOp::WriteKeySet(k)]
    );
    // The node is Committed only once the refresh is done.
    assert_eq!(state_of(&t.view(), DEVICE), DatastoreState::Pending);
    t.answer(ops[0].0, Ok(()));
    let v = t.view();
    assert_eq!(state_of(&v, DEVICE), DatastoreState::Committed);
    let e = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    assert_eq!(e.status.state, DatastoreState::Committed);
}

// UpdateGroup carries a new key set, CAT version, permission and name to
// the members: the new key set Pending and the old one DeletePending, the
// group's ACL entries rewritten, the membership renamed. What fails is
// left for a refresh, CommitFailed for the new key set.
// req: CORE-11.24.7.5-013, CORE-11.24.7.5-014, CORE-11.24.7.5-015, CORE-11.24.4.5-004, CORE-11.24.4.5-005, CORE-11.24.4.9-004
#[test]
fn update_group_reaches_members() {
    let (mut t, entry) = member();
    let u = client::GroupUpdate {
        name: Some("Renamed".into()),
        key_set: Some(5),
        cat_version: Some(2),
        permission: Some(AclPrivilege::Manage),
        ..Default::default()
    };
    // Manage with a key set breaks the entry's rule.
    assert_eq!(
        t.invoke(cmd::UPDATE_GROUP, client::update_group(0x20, &u)),
        Status::CONSTRAINT_ERROR
    );
    let u = client::GroupUpdate {
        permission: Some(AclPrivilege::View),
        ..u
    };
    assert_eq!(
        t.invoke(cmd::UPDATE_GROUP, client::update_group(0x20, &u)),
        Status::SUCCESS
    );
    let v = t.view();
    let k4 = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    let k5 = v.node_key_sets.iter().find(|e| e.key_set == 5).unwrap();
    assert_eq!(k4.status.state, DatastoreState::DeletePending);
    assert_eq!(k5.status.state, DatastoreState::Pending);
    let new_entry = AccessControlEntry {
        privilege: AclPrivilege::View,
        subjects: Some(vec![jf::cat_subject(0x42, 2)]),
        ..entry.clone()
    };
    assert_eq!(v.acls[0].entry, new_entry);
    assert_eq!(v.acls[0].status.state, DatastoreState::Pending);
    assert_eq!(v.endpoint_groups[0].status.state, DatastoreState::Pending);
    let ops = t.ops();
    let kinds: Vec<_> = ops.iter().map(|o| o.2.clone()).collect();
    assert!(kinds.contains(&NodeOp::WriteKeySet(key_set(5, 0x50))));
    assert!(kinds.contains(&NodeOp::RemoveKeySet(4)));
    assert!(kinds.contains(&NodeOp::UpdateAcl {
        old: entry,
        new: new_entry
    }));
    assert!(kinds.contains(&NodeOp::AddGroup {
        endpoint: 1,
        group: 0x20,
        name: "Renamed".into(),
        key_set: Some(5)
    }));
    for (id, _, op) in ops {
        let outcome = match op {
            NodeOp::UpdateAcl { .. } => Ok(()),
            _ => Err(Status::TIMEOUT),
        };
        t.answer(id, outcome);
    }
    let v = t.view();
    let k4 = v.node_key_sets.iter().find(|e| e.key_set == 4).unwrap();
    let k5 = v.node_key_sets.iter().find(|e| e.key_set == 5).unwrap();
    assert_eq!(k4.status.state, DatastoreState::DeletePending);
    assert_eq!(k5.status.state, DatastoreState::CommitFailed);
    assert_eq!(v.endpoint_groups[0].status.state, DatastoreState::Pending);
    assert_eq!(v.acls[0].status.state, DatastoreState::Committed);
    // The refresh applies them.
    t.refresh(
        DEVICE,
        NodeContents {
            groups: vec![(1, 0x20)],
            key_sets: vec![0, 4],
            acl: vec![v.acls[0].entry.clone()],
            ..device_contents()
        },
    );
    let kinds: Vec<_> = t.ops().into_iter().map(|o| o.2).collect();
    assert_eq!(kinds.len(), 3, "{kinds:?}");
    assert!(kinds.contains(&NodeOp::RemoveKeySet(4)));
    assert!(kinds.contains(&NodeOp::WriteKeySet(key_set(5, 0x50))));
}

// ----- refresh ----------------------------------------------------------------------------

/// Every node request still out, answered with `f(op)`.
fn answer_with(t: &mut T, f: impl Fn(&NodeOp) -> Result<(), Status>) -> Vec<NodeOp> {
    let ops = t.ops();
    for (id, _, op) in &ops {
        t.answer(*id, f(op));
    }
    ops.into_iter().map(|o| o.2).collect()
}

// A refresh carries out each Pending and DeletePending membership; a
// failure that may pass (TIMEOUT, BUSY) is tried again at the next
// refresh, any other gives the entry up.
// req: CORE-11.24.7.11-005, CORE-11.24.7.11-006, CORE-11.24.7.11-007, CORE-11.24.7.11-008
#[test]
fn refresh_settles_memberships() {
    let mut t = setup();
    for g in [0x31, 0x32, 0x33] {
        assert_eq!(
            t.invoke(
                cmd::ADD_GROUP,
                client::add_group(&group(g, None, None, None))
            ),
            Status::SUCCESS
        );
    }
    t.add_node(DEVICE, device_contents());
    for g in [0x31, 0x32, 0x33] {
        assert_eq!(
            t.invoke(
                cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
                client::add_group_id_to_endpoint_for_node(DEVICE, 1, g)
            ),
            Status::SUCCESS
        );
    }
    // 0x31 may pass later, 0x32 never will, 0x33 is in.
    answer_with(&mut t, |op| match op {
        NodeOp::AddGroup { group: 0x31, .. } => Err(Status::BUSY),
        NodeOp::AddGroup { group: 0x32, .. } => Err(Status::CONSTRAINT_ERROR),
        _ => Ok(()),
    });
    // 0x33 leaves, and the node is not reached: DeletePending stays.
    assert_eq!(
        t.invoke(
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
            client::remove_group_id_from_endpoint_for_node(DEVICE, 1, 0x33)
        ),
        Status::SUCCESS
    );
    answer_with(&mut t, |_| Err(Status::TIMEOUT));
    t.refresh(
        DEVICE,
        NodeContents {
            groups: vec![(1, 0x33)],
            ..device_contents()
        },
    );
    let v = t.view();
    let groups: Vec<_> = v.endpoint_groups.iter().map(|e| e.group).collect();
    assert_eq!(groups, vec![0x31, 0x33], "0x32 given up");
    let kinds = answer_with(&mut t, |_| Err(Status::TIMEOUT));
    assert_eq!(kinds.len(), 2);
    assert!(kinds.contains(&NodeOp::RemoveGroup {
        endpoint: 1,
        group: 0x33
    }));
    let v = t.view();
    for e in &v.endpoint_groups {
        assert_eq!(e.status.state, DatastoreState::CommitFailed);
        assert_eq!(e.status.failure_code, Status::TIMEOUT.0);
    }
    // Next refresh: both tried again, as what they were.
    t.refresh(
        DEVICE,
        NodeContents {
            groups: vec![(1, 0x33)],
            ..device_contents()
        },
    );
    let kinds = answer_with(&mut t, |_| Ok(()));
    assert!(kinds.contains(&NodeOp::RemoveGroup {
        endpoint: 1,
        group: 0x33
    }));
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, NodeOp::AddGroup { group: 0x31, .. }))
    );
    let v = t.view();
    assert_eq!(v.endpoint_groups.len(), 1);
    assert_eq!(v.endpoint_groups[0].status.state, DatastoreState::Committed);
}

// The same for bindings: carried out, retried on TIMEOUT or BUSY, given up
// otherwise; bindings the node has are added.
// req: CORE-11.24.7.11-009, CORE-11.24.7.11-010, CORE-11.24.7.11-011, CORE-11.24.7.11-012
#[test]
fn refresh_settles_bindings() {
    let mut t = setup();
    t.add_node(DEVICE, device_contents());
    let b: Vec<_> = (1..=3).map(|n| unicast(0xB00 + n, 1, None)).collect();
    for x in &b {
        assert_eq!(
            t.invoke(
                cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE,
                client::add_binding_to_endpoint_for_node(DEVICE, 1, x)
            ),
            Status::SUCCESS
        );
    }
    let (b0, b1) = (b[0], b[1]);
    answer_with(&mut t, |op| match op {
        NodeOp::AddBinding { binding, .. } if *binding == b0 => Err(Status::BUSY),
        NodeOp::AddBinding { binding, .. } if *binding == b1 => Err(Status::FAILURE),
        _ => Ok(()),
    });
    let list_id = t.view().bindings[2].list_id;
    assert_eq!(
        t.invoke(
            cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE,
            client::remove_binding_from_endpoint_for_node(DEVICE, 1, list_id)
        ),
        Status::SUCCESS
    );
    answer_with(&mut t, |_| Err(Status::TIMEOUT));
    let extra = unicast(0xC00, 4, Some(0x0300));
    t.refresh(
        DEVICE,
        NodeContents {
            bindings: vec![(1, b[2]), (2, extra)],
            ..device_contents()
        },
    );
    let v = t.view();
    let targets: Vec<_> = v.bindings.iter().map(|e| e.binding).collect();
    assert_eq!(targets, vec![b[0], b[2], extra]);
    assert_eq!(v.bindings[2].status.state, DatastoreState::Committed);
    let kinds = answer_with(&mut t, |_| Ok(()));
    assert_eq!(
        kinds,
        vec![
            NodeOp::AddBinding {
                endpoint: 1,
                binding: b[0]
            },
            NodeOp::RemoveBinding {
                endpoint: 1,
                binding: b[2]
            }
        ]
    );
    let targets: Vec<_> = t.view().bindings.iter().map(|e| e.binding).collect();
    assert_eq!(targets, vec![b[0], extra]);
}

// Key sets at a refresh: Pending ones sent, failures retried or given up,
// and the settled entries become the node's own.
// req: CORE-11.24.7.11-013, CORE-11.24.7.11-014, CORE-11.24.7.11-015, CORE-11.24.7.11-016
#[test]
fn refresh_settles_key_sets() {
    let mut t = setup();
    for k in [key_set(4, 0x40), key_set(5, 0x50)] {
        assert_eq!(
            t.invoke(cmd::ADD_KEY_SET, client::add_key_set(&k)),
            Status::SUCCESS
        );
    }
    for (g, k) in [(0x41, 4), (0x51, 5)] {
        assert_eq!(
            t.invoke(
                cmd::ADD_GROUP,
                client::add_group(&group(g, Some(k), None, None))
            ),
            Status::SUCCESS
        );
    }
    t.add_node(DEVICE, device_contents());
    for g in [0x41, 0x51] {
        assert_eq!(
            t.invoke(
                cmd::ADD_GROUP_ID_TO_ENDPOINT_FOR_NODE,
                client::add_group_id_to_endpoint_for_node(DEVICE, 1, g)
            ),
            Status::SUCCESS
        );
    }
    answer_with(&mut t, |_| Ok(()));
    // New keys for both: 4 may pass later, 5 never will.
    for k in [key_set(4, 0x48), key_set(5, 0x58)] {
        assert_eq!(
            t.invoke(cmd::UPDATE_KEY_SET, client::update_key_set(&k)),
            Status::SUCCESS
        );
    }
    answer_with(&mut t, |op| match op {
        NodeOp::WriteKeySet(k) if k.id == 4 => Err(Status::TIMEOUT),
        _ => Err(Status::RESOURCE_EXHAUSTED),
    });
    // The node has 0, 5 and a key set 9 the Datastore did not know of.
    t.refresh(
        DEVICE,
        NodeContents {
            groups: vec![(1, 0x41), (1, 0x51)],
            key_sets: vec![0, 5, 9],
            ..device_contents()
        },
    );
    let kinds = answer_with(&mut t, |_| Ok(()));
    assert_eq!(kinds, vec![NodeOp::WriteKeySet(key_set(4, 0x48))]);
    let v = t.view();
    let mut held: Vec<_> = v
        .node_key_sets
        .iter()
        .map(|e| (e.key_set, e.status.state))
        .collect();
    held.sort();
    assert_eq!(
        held,
        vec![
            (0, DatastoreState::Committed),
            (4, DatastoreState::Committed),
            (5, DatastoreState::Committed),
            (9, DatastoreState::Committed),
        ]
    );
}

// ACL entries at a refresh: carried out, retried on TIMEOUT or BUSY, given
// up on RESOURCE_EXHAUSTED or CONSTRAINT_ERROR, and the settled entries
// become the node's ACL.
// req: CORE-11.24.7.11-017, CORE-11.24.7.11-018, CORE-11.24.7.11-019, CORE-11.24.7.11-020
#[test]
fn refresh_settles_acl() {
    let mut t = setup();
    t.add_node(DEVICE, device_contents());
    let e: Vec<_> = (1..=4u64)
        .map(|n| {
            acl(
                AclPrivilege::Operate,
                &[jf::cat_subject(0x40 + n as u16, 1)],
            )
        })
        .collect();
    for x in &e {
        assert_eq!(
            t.invoke(cmd::ADD_ACL_TO_NODE, client::add_acl_to_node(DEVICE, x)),
            Status::SUCCESS
        );
    }
    let (e0, e1, e2) = (e[0].clone(), e[1].clone(), e[2].clone());
    answer_with(&mut t, |op| match op {
        NodeOp::AddAcl(x) if *x == e0 => Err(Status::BUSY),
        NodeOp::AddAcl(x) if *x == e1 => Err(Status::RESOURCE_EXHAUSTED),
        NodeOp::AddAcl(x) if *x == e2 => Err(Status::CONSTRAINT_ERROR),
        _ => Ok(()),
    });
    // The node no longer has entry 3, and has one of its own.
    let own = acl(AclPrivilege::View, &[0x1234]);
    t.refresh(
        DEVICE,
        NodeContents {
            acl: vec![own.clone()],
            ..device_contents()
        },
    );
    let v = t.view();
    let entries: Vec<_> = v.acls.iter().map(|a| a.entry.clone()).collect();
    assert_eq!(entries, vec![e[0].clone(), own]);
    let kinds = answer_with(&mut t, |_| Ok(()));
    assert_eq!(kinds, vec![NodeOp::AddAcl(e[0].clone())]);
    assert!(
        t.view()
            .acls
            .iter()
            .all(|a| a.status.state == DatastoreState::Committed)
    );
}

// ----- review, persistence, fabrics ------------------------------------------------------

// The Datastore reviews what it still has to carry to nodes on its own,
// as often as configured, without touching the nodes' commissioning
// state.
// req: CORE-11.24.4.3-001
#[test]
fn periodic_review() {
    let mut t = setup_with(Some(Duration::from_secs(600)));
    t.add_node(DEVICE, device_contents());
    let entry = acl(AclPrivilege::Operate, &[jf::cat_subject(0x42, 1)]);
    assert_eq!(
        t.invoke(
            cmd::ADD_ACL_TO_NODE,
            client::add_acl_to_node(DEVICE, &entry)
        ),
        Status::SUCCESS
    );
    answer_with(&mut t, |_| Err(Status::TIMEOUT));
    t.w.advance(Duration::from_secs(300));
    assert!(t.ops().is_empty());
    t.w.advance(Duration::from_secs(301));
    let ops = t.ops();
    let [(id, DEVICE, NodeOp::Read)] = ops.as_slice() else {
        panic!("{ops:?}")
    };
    let id = *id;
    assert!(t.ds(|d| d.read_completed(id, Ok(device_contents()))));
    let kinds = answer_with(&mut t, |_| Ok(()));
    assert_eq!(kinds, vec![NodeOp::AddAcl(entry)]);
    let v = t.view();
    assert_eq!(v.acls[0].status.state, DatastoreState::Committed);
    assert_eq!(state_of(&v, DEVICE), DatastoreState::Committed);
    // Nothing left: the next review asks nothing.
    t.w.advance(Duration::from_secs(601));
    assert!(t.ops().is_empty());
    // The application may review whenever it likes.
    assert_eq!(t.ds(|d| d.review()), 0);
}

// The Datastore is kept across a restart, with what is still to be done.
// req: CORE-11.24.6.7-001, CORE-11.24.6.12-001, CORE-11.24.5.2-001
#[test]
fn kept_across_restart() {
    let (mut t, entry) = member();
    let list_id = t.view().acls[0].list_id;
    assert_eq!(
        t.invoke(
            cmd::REMOVE_ACL_FROM_NODE,
            client::remove_acl_from_node(DEVICE, list_id)
        ),
        Status::SUCCESS
    );
    answer_with(&mut t, |_| Err(Status::BUSY));
    let before = {
        let f = t.fabric;
        t.ds(|d| d.store(f).cloned()).unwrap()
    };
    let f = t.fabric;
    let mut w = t.w.restart();
    let now = w.now;
    let after = w
        .node
        .joint_fabric_datastore(now, |d| d.store(f).cloned())
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(before, after);
    // The failed removal is still a removal: the next refresh retries it.
    let r = w
        .node
        .joint_fabric_datastore(now, |d| {
            d.command(f, cmd::REFRESH_NODE, &client::refresh_node(DEVICE))
        })
        .unwrap()
        .unwrap();
    assert_eq!(r, Ok(()));
    let read = match w.node.take_joint_fabric_requests().as_slice() {
        [
            DatastoreRequest::Node {
                id,
                op: NodeOp::Read,
                ..
            },
        ] => *id,
        r => panic!("{r:?}"),
    };
    w.node
        .joint_fabric_datastore(now, |d| {
            d.read_completed(
                read,
                Ok(NodeContents {
                    groups: vec![(1, 0x20)],
                    key_sets: vec![0, 4],
                    acl: vec![entry.clone()],
                    ..device_contents()
                }),
            )
        })
        .unwrap();
    let ops: Vec<_> = w
        .node
        .take_joint_fabric_requests()
        .into_iter()
        .map(|r| match r {
            DatastoreRequest::Node { op, .. } => op,
            r => panic!("{r:?}"),
        })
        .collect();
    assert_eq!(ops, vec![NodeOp::RemoveAcl(entry)]);
}

// Removing the fabric takes its Joint Fabric away.
// req: CORE-11.24-002
#[test]
fn fabric_removal() {
    let mut t = setup();
    let f = t.fabric;
    assert_eq!(t.ds(|d| d.fabrics()), vec![f]);
    let _ = t.w.invoke(
        t.a,
        t.s,
        weft_node::clusters::operational_credentials::ID,
        weft_node::clusters::operational_credentials::cmd::REMOVE_FABRIC,
        support::fields(&[(0, Value::Unsigned(f.into()))]),
        Some(weft_node::clusters::operational_credentials::cmd::NOC_RESPONSE),
    );
    t.w.advance(Duration::from_secs(1));
    assert!(t.ds(|d| d.fabrics()).is_empty());
}

// The values round-trip through their TLV forms, as an administrator
// reads them.
// req: CORE-11.24.5.2-001, CORE-11.24.5.14-001, CORE-11.24.5.9-001
#[test]
fn value_round_trips() {
    let ks = key_set(3, 9);
    assert_eq!(GroupKeySet::from_value(&ks.to_value()), Some(ks));
    let g = group(1, Some(3), Some(0x10), Some(2));
    assert_eq!(GroupEntry::from_value(&g.to_value()), Some(g));
    let a = acl(AclPrivilege::Manage, &[1, 2]);
    assert_eq!(AccessControlEntry::from_value(&a.to_value()), Some(a));
    let b = BindingTarget {
        node: None,
        group: Some(4),
        endpoint: None,
        cluster: None,
    };
    assert_eq!(BindingTarget::from_value(&b.to_value()), Some(b));
    assert!(b.valid());
    assert!(
        !BindingTarget {
            group: Some(0),
            ..b
        }
        .valid()
    );
    let ad = anchor();
    assert_eq!(AdminEntry::from_value(&ad.to_value()), Some(ad));
}

// ----- the administrator's side ----------------------------------------------------------

impl T {
    fn send(&mut self, commands: Vec<client::Command>) {
        for (c, f) in commands {
            assert_eq!(self.invoke(c, f), Status::SUCCESS, "command {c:#x}");
        }
    }
}

// The administrator flows: access for a controller through a group (the
// membership, then the group's ACL entry), a node made controller of a
// group (membership and binding), and access taken away again with the
// group's CAT version moved on.
// req: CORE-11.24.4.9-001, CORE-11.24.4.9-002, CORE-11.24.4.9-004, CORE-11.24.4.4-001, CORE-11.24.4.4-002, CORE-11.24.4.4-003, CORE-11.24.4.5-001, CORE-11.24.4.5-002, CORE-11.24.4.5-003, CORE-11.24.4.5-004, CORE-11.24.4.5-005, CORE-11.24.4.6-001
#[test]
fn administrator_flows() {
    let mut t = setup();
    let ks = key_set(4, 0x40);
    assert_eq!(
        t.invoke(cmd::ADD_KEY_SET, client::add_key_set(&ks)),
        Status::SUCCESS
    );
    let g = group(0x20, Some(4), Some(0x42), Some(1));
    assert_eq!(
        t.invoke(cmd::ADD_GROUP, client::add_group(&g)),
        Status::SUCCESS
    );
    t.add_node(DEVICE, device_contents());
    t.send(client::grant_access(DEVICE, 1, &g));
    answer_with(&mut t, |_| Ok(()));
    let v = t.view();
    assert_eq!(v.endpoint_groups.len(), 1);
    assert_eq!(v.acls.len(), 1);
    assert_eq!(v.acls[0].entry.auth_mode, AclAuthMode::Case);
    assert_eq!(
        v.acls[0].entry.subjects,
        Some(vec![jf::cat_subject(0x42, 1)])
    );
    assert_eq!(v.acls[0].entry.privilege, AclPrivilege::Operate);
    // A group without a CAT is reached by groupcast.
    let gc = client::group_acl(&group(0x21, Some(4), None, None));
    assert_eq!(gc.auth_mode, AclAuthMode::Group);
    assert_eq!(gc.subjects, Some(vec![0x21]));
    // Endpoint 2 controls the group.
    let to_group = BindingTarget {
        node: None,
        group: Some(0x20),
        endpoint: None,
        cluster: Some(6),
    };
    t.send(client::make_controller(DEVICE, 2, &g, &to_group));
    answer_with(&mut t, |_| Ok(()));
    let v = t.view();
    assert_eq!(v.endpoint_groups.len(), 2);
    assert_eq!(v.bindings.len(), 1);
    // Access taken away from endpoint 1, and endpoint 2 no longer a
    // controller.
    let acl_id = v.acls[0].list_id;
    let binding_id = v.bindings[0].list_id;
    t.send(client::revoke_access(DEVICE, 1, &g, Some(acl_id), None));
    t.send(client::revoke_access(
        DEVICE,
        2,
        &GroupEntry {
            cat_version: Some(2),
            ..g.clone()
        },
        None,
        Some(binding_id),
    ));
    answer_with(&mut t, |_| Ok(()));
    let v = t.view();
    assert!(v.acls.is_empty());
    assert!(v.bindings.is_empty());
    assert!(v.endpoint_groups.is_empty());
    let g2 = v.groups.iter().find(|x| x.group == 0x20).unwrap();
    assert_eq!(g2.cat_version, Some(3));
    assert_eq!(g2.key_set, Some(4));
}

// An administrator keeps its Datastore updates and sends them again after
// a temporary failure, here BUSY while a refresh runs, until they go
// through.
// req: CORE-11.24.4-001, CORE-11.24.4-002
#[test]
fn administrator_retries_updates() {
    let mut t = setup();
    assert!(client::temporary(None));
    assert!(client::temporary(Some(Status::RESOURCE_EXHAUSTED)));
    assert!(!client::temporary(Some(Status::NOT_FOUND)));
    assert_eq!(
        t.invoke(cmd::ADD_PENDING_NODE, client::add_pending_node(DEVICE, "x")),
        Status::SUCCESS
    );
    assert_eq!(
        t.invoke(cmd::REFRESH_NODE, client::refresh_node(DEVICE)),
        Status::SUCCESS
    );
    let read = t.ops()[0].0;
    let mut out = client::Outbox::new(Duration::from_secs(30));
    out.push((cmd::REFRESH_NODE, client::refresh_node(DEVICE)));
    out.push((cmd::UPDATE_NODE, client::update_node(DEVICE, "Lamp")));
    let (c, f) = out.next(t.w.now).unwrap();
    // One command at a time.
    assert!(out.next(t.w.now).is_none());
    let st = t.invoke(c, f);
    assert_eq!(st, Status::BUSY);
    assert_eq!(out.answered(Some(st), t.w.now), None);
    assert_eq!(out.len(), 2);
    assert!(out.next(t.w.now).is_none());
    assert_eq!(out.poll_timeout(), Some(t.w.now + Duration::from_secs(30)));
    // The refresh ends; later the retry goes through.
    assert!(t.ds(|d| d.read_completed(read, Ok(device_contents()))));
    t.w.advance(Duration::from_secs(30));
    while let Some((c, f)) = out.next(t.w.now) {
        let st = t.invoke(c, f);
        assert_eq!(out.answered(Some(st), t.w.now), Some(Status::SUCCESS));
        for (id, _, op) in t.ops() {
            assert_eq!(op, NodeOp::Read);
            assert!(t.ds(|d| d.read_completed(id, Ok(device_contents()))));
        }
    }
    assert!(out.is_empty());
    assert_eq!(t.view().nodes[0].name, "Lamp");
}

// A binding naming a cluster fits an endpoint with that client cluster.
// req: CORE-11.24.5.6-004, CORE-11.24.5.6-005
#[test]
fn binding_cluster_on_the_endpoint() {
    let b = unicast(0xB0B, 1, Some(6));
    assert!(client::binding_fits(&b, &[6, 8]));
    assert!(!client::binding_fits(&b, &[8]));
    assert!(client::binding_fits(&unicast(0xB0B, 1, None), &[]));
}

// An administrator keeps one Administer group per fabric and one Manage
// group per ecosystem.
// req: CORE-11.24.5.5-003
#[test]
fn group_permission_advice() {
    let f = formation();
    let groups = vec![
        f.administrator_group.clone(),
        GroupEntry {
            permission: AclPrivilege::Manage,
            ..group(0x30, None, Some(0x30), Some(1))
        },
    ];
    let admin = GroupEntry {
        permission: AclPrivilege::Administer,
        ..group(0x31, None, None, None)
    };
    assert!(!client::permission_fits(&groups, &admin, |_| true));
    // The Administrator group itself, updated, still fits.
    assert!(client::permission_fits(
        &groups,
        &f.administrator_group,
        |_| true
    ));
    let manage = GroupEntry {
        permission: AclPrivilege::Manage,
        ..group(0x32, None, None, None)
    };
    assert!(!client::permission_fits(&groups, &manage, |_| true));
    assert!(client::permission_fits(&groups, &manage, |_| false));
    assert!(client::permission_fits(
        &groups,
        &group(0x33, None, None, None),
        |_| true
    ));
}

// The commissioner's side of 11.24.4.1: the node goes in pending before
// the CASE step, and is committed by a refresh when commissioning
// completed, or taken out again when it failed.
// req: CORE-11.24.4.1-001, CORE-11.24.4.1-002, CORE-11.24.4.1-003, CORE-11.24.4.1-004
#[test]
fn commissioning_flow() {
    let mut t = setup();
    let (c, f) = client::commissioning_started(DEVICE, "Lamp");
    assert_eq!(c, cmd::ADD_PENDING_NODE);
    assert_eq!(t.invoke(c, f), Status::SUCCESS);
    assert_eq!(state_of(&t.view(), DEVICE), DatastoreState::Pending);
    let (c, f) = client::commissioning_finished(DEVICE, true);
    assert_eq!(c, cmd::REFRESH_NODE);
    assert_eq!(t.invoke(c, f), Status::SUCCESS);
    let ops = t.ops();
    let [(id, DEVICE, NodeOp::Read)] = ops.as_slice() else {
        panic!("{ops:?}")
    };
    let id = *id;
    assert!(t.ds(|d| d.read_completed(id, Ok(device_contents()))));
    assert_eq!(state_of(&t.view(), DEVICE), DatastoreState::Committed);
    // A commissioning that failed after the node went in.
    let other = DEVICE + 1;
    t.send(vec![client::commissioning_started(other, "Plug")]);
    assert_eq!(state_of(&t.view(), other), DatastoreState::Pending);
    let (c, f) = client::commissioning_finished(other, false);
    assert_eq!(c, cmd::REMOVE_NODE);
    assert_eq!(t.invoke(c, f), Status::SUCCESS);
    let v = t.view();
    assert_eq!(v.nodes.len(), 1);
    assert_eq!(v.nodes[0].node, DEVICE);
}

// The administrator's side of 11.24.4.2: the node's access goes first
// (ACL entries, bindings, memberships, with the group's CAT version moved
// on), then its entry; the removals still reach the node after the entry
// is gone.
// req: CORE-11.24.4.2-001, CORE-11.24.4.2-002, CORE-11.24.4.2-003
#[test]
fn removing_a_node_from_the_joint_fabric() {
    let (mut t, entry) = member();
    let to_group = BindingTarget {
        node: None,
        group: Some(0x20),
        endpoint: None,
        cluster: Some(6),
    };
    t.send(vec![(
        cmd::ADD_BINDING_TO_ENDPOINT_FOR_NODE,
        client::add_binding_to_endpoint_for_node(DEVICE, 2, &to_group),
    )]);
    t.answer_all(Ok(()));
    let v = t.view();
    let commands = client::remove_from_joint_fabric(&v, DEVICE);
    let ids: Vec<u32> = commands.iter().map(|(c, _)| *c).collect();
    assert_eq!(
        ids,
        vec![
            cmd::REMOVE_ACL_FROM_NODE,
            cmd::REMOVE_BINDING_FROM_ENDPOINT_FOR_NODE,
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
            cmd::UPDATE_GROUP,
            cmd::REMOVE_NODE,
        ]
    );
    t.send(commands);
    let v = t.view();
    assert!(v.nodes.is_empty() && v.acls.is_empty() && v.bindings.is_empty());
    assert!(v.endpoint_groups.is_empty() && v.node_key_sets.is_empty());
    let g = v.groups.iter().find(|g| g.group == 0x20).unwrap();
    assert_eq!(g.cat_version, Some(2));
    // The removals asked for before RemoveNode are still to be carried
    // out on the node; nothing else is.
    let ops = t.ops();
    assert!(ops.iter().all(|(_, n, op)| *n == DEVICE && op.is_removal()));
    assert!(
        ops.iter()
            .any(|(_, _, op)| *op == NodeOp::RemoveAcl(entry.clone()))
    );
    assert!(
        ops.iter()
            .any(|(_, _, op)| matches!(op, NodeOp::RemoveBinding { endpoint: 2, .. }))
    );
    assert!(ops.iter().any(|(_, _, op)| *op
        == NodeOp::RemoveGroup {
            endpoint: 1,
            group: 0x20
        }));
    for (id, _, _) in ops {
        t.answer(id, Ok(()));
    }
    assert!(t.view().nodes.is_empty());
}

// A refresh whose change to a node is overtaken by a newer command on the
// same entry waits for the newer request and still ends, so the node is
// committed and can be refreshed again.
// req: CORE-11.24.7.11-003, CORE-11.24.7.11-005
#[test]
fn refresh_ends_when_its_change_is_overtaken() {
    let (mut t, _) = member();
    // The membership is Pending again (a rename of the group), left
    // unanswered, then RefreshNode resends it.
    let u = client::GroupUpdate {
        name: Some("Renamed".into()),
        ..Default::default()
    };
    assert_eq!(
        t.invoke(cmd::UPDATE_GROUP, client::update_group(0x20, &u)),
        Status::SUCCESS
    );
    let ops = t.ops();
    let [(rename, DEVICE, NodeOp::AddGroup { .. })] = ops.as_slice() else {
        panic!("{ops:?}")
    };
    // The rename's answer is lost: a refresh starts.
    let _ = rename;
    let mut contents = device_contents();
    contents.groups = vec![(1, 0x20)];
    contents.key_sets = vec![0, 4];
    contents.acl = vec![t.view().acls[0].entry.clone()];
    t.ds(|d| d.completed(*rename, Err(Status::TIMEOUT)));
    assert_eq!(
        t.invoke(cmd::REFRESH_NODE, client::refresh_node(DEVICE)),
        Status::SUCCESS
    );
    let ops = t.ops();
    let [(read, DEVICE, NodeOp::Read)] = ops.as_slice() else {
        panic!("{ops:?}")
    };
    let read = *read;
    assert!(t.ds(|d| d.read_completed(read, Ok(contents))));
    let ops = t.ops();
    assert!(
        ops.iter()
            .any(|(_, _, op)| matches!(op, NodeOp::AddGroup { group: 0x20, .. })),
        "{ops:?}"
    );
    assert_eq!(state_of(&t.view(), DEVICE), DatastoreState::Pending);
    // Before the node answers, the membership is taken away: the
    // refresh's request is overtaken by the removal.
    assert_eq!(
        t.invoke(
            cmd::REMOVE_GROUP_ID_FROM_ENDPOINT_FOR_NODE,
            client::remove_group_id_from_endpoint_for_node(DEVICE, 1, 0x20)
        ),
        Status::SUCCESS
    );
    t.answer_all(Ok(()));
    for (id, _, _) in ops {
        t.ds(|d| d.completed(id, Ok(())));
    }
    assert_eq!(state_of(&t.view(), DEVICE), DatastoreState::Committed);
    let f = t.fabric;
    assert!(!t.ds(|d| d.refreshing(f, DEVICE)));
}

// A wildcard read by an administrator the Datastore does not admit (no
// Administrator CAT) leaves its attributes out instead of answering an
// error for each: only the global attributes come back. An admitted
// administrator gets every attribute.
// req: CORE-11.24-001, CORE-11.24-003, CORE-8.4.3.2-017
#[test]
fn wildcard_read_leaves_out_what_is_not_accessible() {
    let mut t = setup();
    let path = AttributePath {
        attribute: None,
        ..AttributePath::new(0, ID, 0)
    };
    let plain = t.plain;
    let reports = t.w.read_paths(t.a, plain, vec![path]);
    assert!(!reports.is_empty());
    for r in &reports {
        match r {
            AttributeReport::Data(d) => {
                assert!(d.path.attribute.unwrap() >= 0xFFF0, "{:?}", d.path)
            }
            AttributeReport::Status(s) => panic!("status in a wildcard read: {s:?}"),
        }
    }
    let s = t.s;
    let reports = t.w.read_paths(t.a, s, vec![path]);
    for a in attr::ALL {
        assert!(
            reports
                .iter()
                .any(|r| matches!(r, AttributeReport::Data(d) if d.path.attribute == Some(a))),
            "attribute {a:#x}"
        );
    }
}
