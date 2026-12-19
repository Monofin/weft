//! Groups from the key distribution Administrator and group sender's side
//! (Core 4.6, 4.17, 4.18.5, 9.11, 11.2, 11.27), and the commissioner and
//! sender policies of Core 2.5.2 and 4.12.2.1, against a Weft node.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::time::{Duration, Instant};

use support::wire::*;
use support::*;
use weft_controller::groups::{
    AuxiliaryAclReview, EpochKey, GroupError, GroupSender, Groups, IPK_KEY_SET, KeySet,
    McastPolicy, PLACEHOLDER_KEY_SET, ROTATE_MARGIN, answer_counter_sync, gkm, groupcast,
    join_as_sender, join_group, mapping_through_groupcast, rollout_order, update_group_key,
};
use weft_controller::im::{entries, field, field_u64};
use weft_controller::policy::{IcdRediscovery, is_icd, is_test_vendor, may_commission};
use weft_im::engine::client::{ClientEvent, Command};
use weft_im::engine::model::Endpoint;
use weft_im::*;
use weft_message::group::GroupKey;
use weft_message::header::{Destination, MessageHeader, PayloadHeader, SessionType};
use weft_message::security::{NonceSource, open, seal};
use weft_message::status::opcode;
use weft_message::{Event, ProtocolId, SessionHandle};
use weft_node::app::Device;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_node::icd::IcdConfig;
use weft_node::runtime::Config as NodeConfig;
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;
use weft_tlv::Value;

const DESCRIPTOR: u32 = 0x001D;
const SERVER_LIST: u32 = 0x0001;
const BASIC: u32 = 0x0028;

fn commissioned() -> (World, usize, SessionHandle) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c)
}

fn light(w: &mut World, key: &[u8]) -> u16 {
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::None,
            trigger_effect: false,
        })
        .with_groups(false);
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(key, e, now).unwrap();
    w.node.take_effects();
    n
}

fn status_of(ev: &[ClientEvent]) -> Option<Status> {
    ev.iter().find_map(|e| match e {
        ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) => Some(s.status.status),
        _ => None,
    })
}

fn run(w: &mut World, a: usize, c: SessionHandle, cmd: Command) -> Option<Status> {
    status_of(&w.invoke_commands(a, c, vec![cmd], None))
}

fn epoch(k: u8, t: u64) -> EpochKey {
    EpochKey {
        key: [k; 16],
        start_time: t,
    }
}

/// (GroupID, Endpoints, KeySetID, McastAddrPolicy) of each membership.
fn memberships(w: &mut World, a: usize, c: SessionHandle) -> Vec<(u16, Vec<u64>, u64, u64)> {
    let v = w
        .read(a, c, groupcast::ID, groupcast::attr::MEMBERSHIP)
        .unwrap();
    entries(&v)
        .iter()
        .map(|e| {
            let eps = field(&e.value, 1)
                .map(|l| {
                    entries(l)
                        .iter()
                        .filter_map(|x| match x.value {
                            Value::Unsigned(n) => Some(n),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            (
                field_u64(&e.value, 0).unwrap() as u16,
                eps,
                field_u64(&e.value, 2).unwrap(),
                field_u64(&e.value, 4).unwrap(),
            )
        })
        .collect()
}

// The Administrator picks Group IDs itself, unique on the fabric (it
// first learns the IDs the node already uses), gives groups of different
// purposes different key sets and never the reserved ones, addresses
// groups through the shared address by default and keeps per-group
// addresses within a budget. It joins a listener's endpoints, changes only
// a key with UpdateGroupKey, delivers new keys with KeySetWrite and maps
// groups through Groupcast when the node has that feature.
// req: CORE-4.17.1.1-001, CORE-4.17.1.1-002, CORE-11.27.5.4-002, CORE-9.11-001, CORE-11.2.6.1-006, CORE-11.27.5.1-002, CORE-11.27.5.1-005, CORE-11.27.7.1-003, CORE-11.27.7.1-008, CORE-11.2.4.2-002, CORE-11.27.9-001
#[test]
fn groups_are_allocated_and_joined() {
    let (mut w, a, c) = commissioned();
    let ep = light(&mut w, b"lamp");
    let fm = w.read(a, c, gkm::ID, 0xFFFC).unwrap();
    let Value::Unsigned(fm) = fm else { panic!() };
    assert!(mapping_through_groupcast(fm as u32));

    // Another Administrator's group, already on the node.
    let theirs = KeySet::new(0x0E01, vec![epoch(0x11, 1)]).unwrap();
    assert_eq!(run(&mut w, a, c, theirs.write()), Some(Status::SUCCESS));
    let foreign = weft_controller::groups::Group {
        id: 0x0777,
        purpose: "theirs".into(),
        key_set: 0x0E01,
        policy: McastPolicy::IanaAddr,
    };
    assert_eq!(
        run(
            &mut w,
            a,
            c,
            join_group(&foreign, &[ep], None, None).unwrap()
        ),
        Some(Status::SUCCESS)
    );

    let mut groups = Groups::new(1);
    let m = w
        .read(a, c, groupcast::ID, groupcast::attr::MEMBERSHIP)
        .unwrap();
    groups.observe_membership(&m);
    let km = w.read(a, c, gkm::ID, gkm::attr::GROUP_KEY_MAP).unwrap();
    groups.observe_key_map(&km);
    assert!(!groups.is_free(0x0777), "learned from the node");
    assert!(!groups.is_free(0));

    let mut d = drbg();
    let l1 = groups.create(&mut d, "lighting", None).unwrap();
    let l2 = groups.create(&mut d, "lighting", None).unwrap();
    let s1 = groups.create(&mut d, "sprinklers", None).unwrap();
    assert!(l1.id != l2.id && l1.id != s1.id && l2.id != s1.id);
    assert!(![l1.id, l2.id, s1.id].contains(&0x0777));
    assert_eq!(l1.key_set, l2.key_set, "same purpose, same keys");
    assert_ne!(l1.key_set, s1.key_set, "unrelated groups, separate keys");
    for k in [l1.key_set, s1.key_set] {
        assert!(k != IPK_KEY_SET && k != PLACEHOLDER_KEY_SET);
    }
    assert_eq!(l1.policy, McastPolicy::IanaAddr);
    let p = groups
        .create(&mut d, "sensors", Some(McastPolicy::PerGroup))
        .unwrap();
    assert_eq!(p.policy, McastPolicy::PerGroup);
    assert_eq!(
        groups
            .create(&mut d, "sensors", Some(McastPolicy::PerGroup))
            .err(),
        Some(GroupError::PerGroupBudget)
    );

    let ks = KeySet::new(l1.key_set, vec![epoch(0x5A, 1)]).unwrap();
    assert_eq!(run(&mut w, a, c, ks.write()), Some(Status::SUCCESS));
    assert_eq!(
        run(&mut w, a, c, join_group(&l1, &[ep], None, None).unwrap()),
        Some(Status::SUCCESS)
    );
    let m = memberships(&mut w, a, c);
    let mine = m.iter().find(|x| x.0 == l1.id).unwrap();
    assert_eq!(mine.1, vec![u64::from(ep)]);
    assert_eq!((mine.2, mine.3), (u64::from(l1.key_set), 0));

    // Only the key changes: UpdateGroupKey.
    let ks2 = KeySet::new(s1.key_set, vec![epoch(0x6B, 1)]).unwrap();
    assert_eq!(run(&mut w, a, c, ks2.write()), Some(Status::SUCCESS));
    assert_eq!(
        run(&mut w, a, c, update_group_key(l1.id, s1.key_set, None)),
        Some(Status::SUCCESS)
    );
    let m = memberships(&mut w, a, c);
    assert_eq!(
        m.iter().find(|x| x.0 == l1.id).unwrap().2,
        u64::from(s1.key_set)
    );

    // A new key for an existing key set goes through KeySetWrite.
    let mut ks = ks;
    ks.roll(epoch(0x7C, 1_000)).unwrap();
    assert_eq!(run(&mut w, a, c, ks.write()), Some(Status::SUCCESS));

    // A sender-only member lists no endpoints.
    let s = join_as_sender(&l2, None);
    let f = s.data.fields.as_ref().unwrap();
    assert_eq!(field(f, 1), Some(&Value::Array(vec![])));
}

// Group IDs come only from the application range, never a universal
// group's ID, even when every other application ID is taken; a listener
// joins with 1 to 20 endpoints and never the root endpoint; a key set
// never starts its first epoch at time 0, which a node refuses.
// req: CORE-4.17.1.1-001, CORE-11.27.5.4-002, CORE-11.27.7.1-009, CORE-11.27.7.1-010, CORE-11.2.7.1-004
#[test]
fn group_ids_endpoints_and_start_times_stay_valid() {
    let mut groups = Groups::new(0);
    let taken = Value::Array(
        (1u16..=0xFEFE)
            .map(|id| {
                weft_tlv::Element::anonymous(Value::Structure(vec![weft_tlv::Element::new(
                    weft_tlv::Tag::Context(0),
                    Value::Unsigned(id.into()),
                )]))
            })
            .collect(),
    );
    groups.observe_membership(&taken);
    for id in [0u16, 0xFF00, 0xFFFC, 0xFFFD, 0xFFFE, 0xFFFF] {
        assert!(!groups.is_free(id), "{id:#06x}");
    }
    let mut d = drbg();
    let g = groups.create(&mut d, "lighting", None).unwrap();
    assert_eq!(g.id, 0xFEFF, "the one application ID left");
    assert_eq!(
        groups.create(&mut d, "lighting", None).err(),
        Some(GroupError::Exhausted),
        "never a universal group ID"
    );

    assert_eq!(
        join_group(&g, &[], None, None).err(),
        Some(GroupError::Endpoints)
    );
    assert_eq!(
        join_group(&g, &[0, 1], None, None).err(),
        Some(GroupError::Endpoints)
    );
    let many: Vec<u16> = (1..=21).collect();
    assert_eq!(
        join_group(&g, &many, None, None).err(),
        Some(GroupError::Endpoints)
    );
    assert!(join_group(&g, &many[..20], None, None).is_ok());

    assert_eq!(
        KeySet::new(0x10, vec![epoch(1, 0)]).err(),
        Some(GroupError::EpochKeys)
    );
    let (mut w, a, c) = commissioned();
    let ks = KeySet::new(0x10, vec![epoch(1, 1)]).unwrap();
    let mut zero = ks.write();
    if let Some(Value::Structure(f)) = &mut zero.data.fields
        && let Value::Structure(set) = &mut f[0].value
    {
        set[3].value = Value::Unsigned(0);
    }
    assert_eq!(
        run(&mut w, a, c, zero),
        Some(Status::INVALID_COMMAND),
        "what the helper keeps a client from sending"
    );
    assert_eq!(run(&mut w, a, c, ks.write()), Some(Status::SUCCESS));
}

// Key sets hold one to three epoch keys; a node without time gets every
// key in rotation and is updated before the new key starts, nodes with
// time after.
// req: CORE-4.17.3.2-001, CORE-4.17.3.4-001, CORE-4.17.3.4-002
#[test]
fn key_sets_and_their_rollout() {
    assert_eq!(KeySet::new(0x10, vec![]).err(), Some(GroupError::EpochKeys));
    assert_eq!(
        KeySet::new(0x10, (1..=4).map(|i| epoch(i, i.into())).collect()).err(),
        Some(GroupError::EpochKeys)
    );
    assert_eq!(
        KeySet::new(0, vec![epoch(1, 1)]).err(),
        Some(GroupError::KeySetId)
    );
    let mut ks = KeySet::new(0x10, vec![epoch(1, 100)]).unwrap();
    ks.roll(epoch(2, 200)).unwrap();
    ks.roll(epoch(3, 300)).unwrap();
    ks.roll(epoch(4, 400)).unwrap();
    assert_eq!(ks.epochs().len(), 3);
    assert_eq!(ks.epochs()[0].key, [2; 16]);
    assert_eq!(ks.roll(epoch(5, 50)).err(), Some(GroupError::EpochKeys));

    assert_eq!(ks.for_node(false, 250, false).epochs().len(), 3);
    let timed = ks.for_node(true, 350, false);
    assert_eq!(timed.epochs()[0].key, [3; 16]);
    assert_eq!(timed.epochs().len(), 2);
    let small = ks.for_node(false, 250, true);
    assert_eq!(
        small.epochs().iter().map(|e| e.key[0]).collect::<Vec<_>>(),
        vec![2, 3],
        "the current key and the next"
    );
    assert_eq!(
        rollout_order(&[(1, true), (2, false), (3, true), (4, false)]),
        vec![2, 4, 1, 3]
    );

    let (mut w, a, c) = commissioned();
    let Value::Unsigned(fm) = w.read(a, c, gkm::ID, 0xFFFC).unwrap() else {
        panic!()
    };
    let gcast = mapping_through_groupcast(fm as u32);
    let timeless = ks.for_node(false, 250, gcast);
    assert_eq!(run(&mut w, a, c, timeless.write()), Some(Status::SUCCESS));
    let r = w
        .invoke(
            a,
            c,
            gkm::ID,
            gkm::cmd::KEY_SET_READ,
            fields(&[(0, u(0x10))]),
            Some(gkm::cmd::KEY_SET_READ_RESPONSE),
        )
        .unwrap();
    let (_, f) = response(&r).unwrap();
    let set = field(&f, 0).unwrap();
    for (i, t) in [(3u8, 200u64), (5, 300)] {
        assert_eq!(field_u64(set, i), Some(t));
    }
}

// The sender's group counters start at random values and start again at
// new ones after a factory reset; a key is due for rotation well before
// its counter space runs out, and once it does run out nothing more goes
// out under it until a new key comes over a unicast session.
// req: CORE-4.6.1.3-001, CORE-4.6.4-001, CORE-4.6.4-002, CORE-4.6.4-003
#[test]
fn group_sender_counters() {
    let mut d = drbg();
    let mut s = GroupSender::new(&mut d);
    let first = s.counters();
    let other = GroupSender::new(&mut d).counters();
    assert_ne!(first, other);
    s.factory_reset(&mut d);
    assert_ne!(s.counters(), first);

    let mut s = GroupSender::restore(10, 10, &[]);
    assert_eq!(s.next_data(1), Ok(11));
    assert_eq!(s.next_control(), 11);
    assert!(!s.needs_rotation(1));

    // Restored far into the key's counter space: due for a new key.
    let first = 11u32;
    let due = GroupSender::restore(
        first.wrapping_add(u32::MAX - ROTATE_MARGIN),
        0,
        &[(1, first)],
    );
    assert!(due.needs_rotation(1));
    assert!(!due.needs_rotation(2), "other keys are fresh");
    let early = GroupSender::restore(first.wrapping_add(1000), 0, &[(1, first)]);
    assert!(!early.needs_rotation(1));

    // The next value would repeat one already used with the key.
    let mut spent = GroupSender::restore(first.wrapping_sub(1), 0, &[(1, first)]);
    assert_eq!(spent.history(), vec![(1, first)]);
    assert_eq!(spent.next_data(1), Err(GroupError::KeyRetired));
    assert!(spent.next_data(2).is_ok(), "another key set may go on");
    spent.key_installed(1);
    assert!(spent.next_data(1).is_ok(), "after a new key over unicast");
}

// A request for counter synchronization addressed to this node, under a
// group key it holds, gets a response under the same key and exchange
// with every header and payload field the responder sets; anything not
// for it gets nothing.
// req: CORE-4.18.5-022, CORE-4.18.5-023, CORE-4.18.5-024, CORE-4.18.5-025, CORE-4.18.5-026, CORE-4.18.5-027, CORE-4.18.5-028, CORE-4.18.5-029, CORE-4.18.5-030, CORE-4.18.5-031, CORE-4.18.5-032, CORE-4.18.5-033, CORE-4.18.5-034, CORE-4.18.5-035, CORE-4.18.5-036
#[test]
fn counter_sync_responses() {
    let gk = GroupKey::derive(1, 0x10, &[0x5A; 16], &[1, 2, 3, 4, 5, 6, 7, 8], vec![0x101]);
    let me = 0x1111;
    let peer = 0x2222;
    let mut d = drbg();
    let mut sender = GroupSender::new(&mut d);
    sender.next_data(0x10).unwrap();
    let data_counter = sender.counters().0;
    let challenge = [9u8, 8, 7, 6, 5, 4, 3, 2];
    let request = |dest: u64, control: bool| {
        let ph = PayloadHeader {
            initiator: true,
            reliable: true,
            ack: None,
            opcode: opcode::MSG_COUNTER_SYNC_REQ,
            exchange_id: 0x4321,
            protocol: ProtocolId::SECURE_CHANNEL,
        };
        let mut plain = Vec::new();
        ph.encode(&mut plain);
        plain.extend_from_slice(&challenge);
        let h = MessageHeader {
            session_id: gk.session_id,
            session_type: SessionType::Group,
            privacy: true,
            control,
            counter: 77,
            source: Some(peer),
            destination: Destination::Node(dest),
        };
        seal(&h, &plain, &gk.key, peer)
    };
    let keys = [(gk.key.clone(), gk.session_id)];
    assert!(answer_counter_sync(&request(0x3333, true), &keys, me, &mut sender).is_none());
    assert!(answer_counter_sync(&request(me, false), &keys, me, &mut sender).is_none());
    let other = [(weft_crypto::SymmetricKey([1; 16]), gk.session_id)];
    assert!(answer_counter_sync(&request(me, true), &other, me, &mut sender).is_none());

    let rsp = answer_counter_sync(&request(me, true), &keys, me, &mut sender).unwrap();
    // S=1 and DSIZ=1 in the flags octet, C and P and group session type in
    // the security flags.
    assert_eq!(rsp[0] & 0x04, 0x04);
    assert_eq!(rsp[0] & 0x03, 0x01);
    let o = open(&rsp, &gk.key, NonceSource::Header).unwrap();
    let h = o.header;
    assert!(h.privacy && h.control);
    assert_eq!(h.session_type, SessionType::Group);
    assert_eq!(h.session_id, gk.session_id);
    assert_eq!(h.source, Some(me));
    assert_eq!(h.destination, Destination::Node(peer));
    let (ph, n) = PayloadHeader::decode(&o.payload).unwrap();
    assert_eq!(ph.opcode, opcode::MSG_COUNTER_SYNC_RSP);
    assert_eq!(ph.protocol, ProtocolId::SECURE_CHANNEL);
    assert_eq!(ph.exchange_id, 0x4321);
    assert!(!ph.initiator && ph.reliable);
    assert_eq!(ph.ack, Some(77));
    let body = &o.payload[n..];
    assert_eq!(body[..4], data_counter.to_le_bytes());
    assert_eq!(body[4..12], challenge);
}

// Changes of SoftwareVersion or ConfigurationVersion, seen when the
// session comes back or in reports, prompt a review of auxiliary ACL
// choices.
// req: CORE-11.27.10-006, CORE-11.27.10-007
#[test]
fn auxiliary_acl_review_follows_versions() {
    let (mut w, a, c) = commissioned();
    let versions = |w: &mut World| {
        let get = |w: &mut World, at| match w.read_at(a, c, 0, BASIC, at).unwrap() {
            Value::Unsigned(v) => v,
            v => panic!("{v:?}"),
        };
        (get(w, 0x0009), get(w, 0x0018))
    };
    let mut r = AuxiliaryAclReview::new();
    let (sw, cfg) = versions(&mut w);
    assert!(!r.observe(NODE, sw, cfg));
    assert!(!r.observe(NODE, sw, cfg));
    light(&mut w, b"new");
    let (sw2, cfg2) = versions(&mut w);
    assert_ne!(cfg, cfg2, "a new endpoint changes the configuration");
    assert!(r.observe(NODE, sw2, cfg2));
    assert!(!r.observe(NODE, sw2, cfg2));
    assert!(r.observe(NODE, sw2 + 1, cfg2), "a firmware update too");
}

// Commissioners keep test-vendor devices off operational fabrics unless
// the user accepted the risk.
// req: CORE-2.5.2-001
#[test]
fn test_vendor_ids_need_the_users_consent() {
    let (mut w, a, c) = commissioned();
    let Value::Unsigned(vid) = w.read_at(a, c, 0, BASIC, 0x0002).unwrap() else {
        panic!()
    };
    let vid = vid as u16;
    assert!(is_test_vendor(vid), "the test node uses a test VID");
    assert!(!may_commission(vid, false));
    assert!(may_commission(vid, true));
    assert!(may_commission(0x1234, false));
    assert!(!may_commission(0xFFF4, false) && may_commission(0xFFF5, false));
}

// When a message to an ICD needs its first retry, the sender looks the
// node up again at the same time; a node that is not an ICD is not.
// req: CORE-4.12.2.1-011
#[test]
fn an_unresponsive_icd_is_resolved_again() {
    let mut nc = NodeConfig::new("eth0");
    nc.icd = Some(IcdConfig::short_idle_time());
    let mut w = World::configured(
        CommissioningFlow::Standard,
        nc,
        Default::default(),
        Instant::now(),
    );
    let a = w.admin();
    let (fi, c) = w.commission(a, NODE);
    let servers = w.read_at(a, c, 0, DESCRIPTOR, SERVER_LIST).unwrap();
    assert!(is_icd(&servers));
    let cfid = u64::from_be_bytes(
        w.node
            .core()
            .fabrics
            .get(fi)
            .unwrap()
            .compressed_fabric_id(),
    );
    let mut r = IcdRediscovery::new();
    r.session(c, cfid, NODE, true);

    w.cut_to_node = true;
    w.start_invoke_at(a, c, 0, BASIC, 0x00FF, fields(&[]), None);
    w.admins[a].events.clear();
    w.advance(Duration::from_secs(5));
    let names: Vec<String> = w.admins[a]
        .events
        .iter()
        .filter_map(|e| match e {
            SessionEvent::Layer(ev) => r.on_event(ev),
            _ => None,
        })
        .collect();
    assert_eq!(names.len(), 1, "once, at the first retry");
    assert!(w.operational().contains(&names[0]), "{names:?}");

    r.session(c, cfid, NODE, false);
    assert!(
        r.on_event(&Event::PeerUnresponsive { session: c })
            .is_none()
    );
}
