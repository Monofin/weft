//! Administering a node's Access Control cluster (Core 9.10) against a
//! Weft node.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::collections::BTreeMap;

use support::wire::*;
use support::*;
use weft_controller::acl::{
    self, AUTH_CASE, AclError, Entry, Outcome, Review, Target, check_keeps_admin, encode, grant,
    ids, narrow_device_type, outcome, parse, privilege, replace_own_admin, review_request,
};
use weft_controller::im::{AttributeCache, command, entries, field_u64};
use weft_im::acl::{Restriction, RestrictionEntry, RestrictionType};
use weft_im::clusters::access_control::{self, ManagedDevice, feature};
use weft_im::engine::client::ClientEvent;
use weft_im::engine::model::Endpoint;
use weft_im::model::cluster::{ClusterInstance, InstanceConfig};
use weft_im::model::event::Timestamp;
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::app::Device;
use weft_node::app::identify::{self as idf, IdentifyType};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

const LIGHT: u32 = 0xFFF1_0001;
const IDENTIFY: u32 = 0x0003;
const DESCRIPTOR: u32 = 0x001D;
const LOW_POWER: u32 = 0x0508;

fn setup() -> (World, usize, SessionHandle, u16) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let d = Device::new()
        .with_identify(idf::Config {
            identify_type: IdentifyType::None,
            trigger_effect: false,
        })
        .with_low_power();
    let (_, clusters) = w.node.device(d).unwrap();
    let mut e = Endpoint {
        device_types: vec![(LIGHT, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"lamp", e, now).unwrap();
    w.node.take_effects();
    (w, a, c, n)
}

fn acl_path() -> AttributePath {
    AttributePath::new(0, ids::ID, ids::ACL)
}

fn cache_acl(w: &mut World, a: usize, c: SessionHandle) -> AttributeCache {
    let mut cache = AttributeCache::new();
    cache.apply(&w.read_paths(a, c, vec![acl_path()]));
    cache
}

fn write_statuses(ev: &[ClientEvent]) -> Vec<Status> {
    ev.iter()
        .filter_map(|e| match e {
            ClientEvent::WriteStatuses(_, s) => Some(s.iter().map(|x| x.status.status)),
            _ => None,
        })
        .flatten()
        .collect()
}

fn write_list(
    w: &mut World,
    a: usize,
    c: SessionHandle,
    cache: &AttributeCache,
    l: &[Entry],
) -> Vec<Status> {
    let item = cache.conditional_write(acl_path(), encode(l));
    write_statuses(&w.write_items(a, c, vec![item], None))
}

// A grant to a second subject under the same conditions joins the entry
// that already grants it, and every write of the list is conditional on
// the version the Administrator last saw.
// req: CORE-9.10.6.2-002, CORE-9.10.6.2-003, CORE-9.10.7-002
#[test]
fn grants_merge_and_writes_are_conditional() {
    let (mut w, a, c, n) = setup();
    let cache = cache_acl(&mut w, a, c);
    let mut list = parse(cache.get(0, ids::ID, ids::ACL).unwrap());
    assert_eq!(list.len(), 1);
    check_keeps_admin(&list, ADMIN, &[]).unwrap();
    let Ok(Value::Unsigned(per)) = w.read_at(a, c, 0, ids::ID, ids::SUBJECTS_PER_ENTRY) else {
        panic!()
    };
    let t = vec![Target {
        cluster: None,
        endpoint: Some(n),
        device_type: None,
    }];
    grant(
        &mut list,
        privilege::OPERATE,
        AUTH_CASE,
        0x1111,
        t.clone(),
        per as usize,
    );
    grant(
        &mut list,
        privilege::OPERATE,
        AUTH_CASE,
        0x2222,
        t.clone(),
        per as usize,
    );
    grant(
        &mut list,
        privilege::OPERATE,
        AUTH_CASE,
        0x2222,
        t.clone(),
        per as usize,
    );
    assert_eq!(list.len(), 2, "one entry for both");
    assert_eq!(list[1].subjects, vec![0x1111, 0x2222]);
    // A full entry is not stretched.
    let mut small = list.clone();
    grant(
        &mut small,
        privilege::OPERATE,
        AUTH_CASE,
        0x3333,
        t.clone(),
        2,
    );
    assert_eq!(small.len(), 3);

    assert_eq!(
        write_list(&mut w, a, c, &cache, &list),
        vec![Status::SUCCESS]
    );
    let back = parse(&w.read_at(a, c, 0, ids::ID, ids::ACL).unwrap());
    assert_eq!(back, list);
    // The same write again, from the now stale version, is refused.
    assert_eq!(
        write_list(&mut w, a, c, &cache, &small),
        vec![Status::DATA_VERSION_MISMATCH]
    );
    let fresh = cache_acl(&mut w, a, c);
    assert_eq!(
        write_list(&mut w, a, c, &fresh, &small),
        vec![Status::SUCCESS]
    );
}

// A device type target covers every cluster of every endpoint with that
// type; the Administrator reads the Descriptors and targets the endpoints
// or clusters it means instead.
// req: CORE-9.10.6.2-004, CORE-9.10.6.2-005, CORE-9.10.6.2-006
#[test]
fn device_type_targets_are_narrowed() {
    let (mut w, a, c, n) = setup();
    let mut cache = AttributeCache::new();
    cache.apply(&w.read_paths(
        a,
        c,
        vec![AttributePath {
            cluster: Some(DESCRIPTOR),
            ..Default::default()
        }],
    ));
    let mut eps = BTreeMap::new();
    for ep in cache.endpoints() {
        let types = cache
            .get(ep, DESCRIPTOR, 0)
            .map(|l| {
                entries(l)
                    .iter()
                    .filter_map(|e| field_u64(&e.value, 0).map(|t| t as u32))
                    .collect()
            })
            .unwrap_or_default();
        let servers = cache
            .get(ep, DESCRIPTOR, 1)
            .map(|l| {
                entries(l)
                    .iter()
                    .filter_map(|e| match e.value {
                        Value::Unsigned(v) => Some(v as u32),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        eps.insert(ep, (types, servers));
    }
    let whole = narrow_device_type(LIGHT, &eps, None);
    assert_eq!(
        whole,
        vec![Target {
            cluster: None,
            endpoint: Some(n),
            device_type: None
        }]
    );
    let only = narrow_device_type(LIGHT, &eps, Some(&[IDENTIFY, 0x0006]));
    assert_eq!(
        only,
        vec![Target {
            cluster: Some(IDENTIFY),
            endpoint: Some(n),
            device_type: None
        }],
        "only the clusters it has"
    );
    let mut list = parse(&w.read_at(a, c, 0, ids::ID, ids::ACL).unwrap());
    grant(&mut list, privilege::OPERATE, AUTH_CASE, 0x1111, only, 4);
    let cache = cache_acl(&mut w, a, c);
    assert_eq!(
        write_list(&mut w, a, c, &cache, &list),
        vec![Status::SUCCESS]
    );
}

// The Administrator changes its own entry by adding the new one before
// removing the old, never through a list without its access.
// req: CORE-9.10.6.2-007, CORE-9.10.6.2-008
#[test]
fn own_admin_entry_is_replaced_safely() {
    let (mut w, a, c, _) = setup();
    let list = parse(&w.read_at(a, c, 0, ids::ID, ids::ACL).unwrap());
    let idx = list.iter().position(|e| e.administers(ADMIN, &[])).unwrap();
    let new = Entry {
        subjects: vec![ADMIN, 0x5555],
        ..list[idx].clone()
    };
    let steps = replace_own_admin(&list, idx, new.clone(), ADMIN, &[]).unwrap();
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0].len(), 2, "both at first");
    for s in &steps {
        let cache = cache_acl(&mut w, a, c);
        assert_eq!(write_list(&mut w, a, c, &cache, s), vec![Status::SUCCESS]);
    }
    let back = parse(&w.read_at(a, c, 0, ids::ID, ids::ACL).unwrap());
    assert_eq!(back, vec![new]);

    // An entry without its own access is refused.
    let foreign = Entry {
        subjects: vec![0x5555],
        ..back[0].clone()
    };
    assert_eq!(
        replace_own_admin(&back, 0, foreign, ADMIN, &[]).err(),
        Some(AclError::LocksOut)
    );

    // Access through a CASE Authenticated Tag: an entry for version 2 of
    // tag 0xABCD keeps an Administrator holding version 2 or later, not
    // one holding version 1.
    let by_cat = Entry {
        subjects: vec![0xFFFF_FFFD_ABCD_0002],
        ..back[0].clone()
    };
    for (held, keeps) in [
        (0xABCD_0001, false),
        (0xABCD_0002, true),
        (0xABCD_0003, true),
    ] {
        assert_eq!(
            check_keeps_admin(std::slice::from_ref(&by_cat), 0x5555, &[held]).is_ok(),
            keeps,
            "{held:#x}"
        );
    }
}

struct Reviewer;

impl ManagedDevice for Reviewer {
    fn review(&mut self, _fabric: u8, _arl: &[RestrictionEntry]) -> u64 {
        0x7E57
    }
}

// A restriction comes back as ACCESS_RESTRICTED, which the client treats
// as the maker's restriction rather than a failure; it can ask for a
// review, and when the review completes it shows the user the device's
// VendorID with the instructions, and an https URL expanded with its
// callback, never another scheme.
// req: CORE-9.10.4.2-004, CORE-9.10.9.3-014, CORE-9.10.9.3-015
#[test]
fn restrictions_and_their_review() {
    let (mut w, a, c, n) = setup();
    let e = &mut w.node.engine;
    // The node ships without the Managed Device feature: give its root
    // Access Control instance the feature, as a managed product would.
    let features = feature::AUXILIARY | feature::MANAGED_DEVICE;
    e.model
        .endpoints
        .get_mut(&0)
        .unwrap()
        .clusters
        .get_mut(&ids::ID)
        .unwrap()
        .instance = ClusterInstance::new(
        &access_control::DEF,
        &InstanceConfig {
            feature_map: features,
            ..Default::default()
        },
        0,
    )
    .unwrap();
    e.model.restrictable.insert((n, LOW_POWER));
    e.access_control.feature_map |= feature::MANAGED_DEVICE;
    e.access_control.managed = Some(Box::new(Reviewer));
    e.access_control.set_arl(
        1,
        vec![RestrictionEntry {
            fabric_index: Some(1),
            endpoint: n,
            cluster: LOW_POWER,
            restrictions: vec![Restriction {
                kind: RestrictionType::CommandForbidden,
                id: Some(0),
            }],
        }],
    );
    let ev = w.invoke_commands(
        a,
        c,
        vec![command(
            n,
            LOW_POWER,
            0,
            weft_controller::im::fields(vec![]),
            None,
        )],
        None,
    );
    let s: Vec<Status> = ev
        .iter()
        .filter_map(|e| match e {
            ClientEvent::InvokeResponse(_, InvokeResponse::Status(s)) => Some(s.status.status),
            _ => None,
        })
        .collect();
    assert_eq!(
        s.iter().map(|s| outcome(*s)).collect::<Vec<_>>(),
        vec![Outcome::Restricted]
    );
    assert_eq!(outcome(Status::SUCCESS), Outcome::Done);
    assert_eq!(
        outcome(Status::UNSUPPORTED_ACCESS),
        Outcome::Failed(Status::UNSUPPORTED_ACCESS)
    );

    let Ok(Value::Unsigned(vid)) = w.read_at(a, c, 0, 0x0028, 2) else {
        panic!()
    };
    let r = w.invoke_commands(a, c, vec![review_request()], None);
    let resp = r
        .iter()
        .find_map(|e| match e {
            ClientEvent::InvokeResponse(_, InvokeResponse::Command(d)) => d.fields.clone(),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{r:?}"));
    let review = Review::started(&resp, vid as u16).unwrap();
    assert_eq!(review.token, 0x7E57);

    let url = "https://example.com/arl?vid=FFF1&MTcu=_#top";
    let done = w
        .node
        .engine
        .access_control
        .review_complete(
            1,
            0x7E57,
            Some("Open the maker's app"),
            Some(url),
            Timestamp::System(1),
        )
        .unwrap();
    w.node.engine.emit(done);
    let data = w
        .node
        .engine
        .events
        .records()
        .filter(|r| r.cluster == ids::ID && r.event == ids::FABRIC_RESTRICTION_REVIEW_UPDATE)
        .map(|r| r.data.clone())
        .last()
        .unwrap();
    let u = review.update(&data, Some("myapp://done?x=1")).unwrap();
    assert_eq!(u.vendor_id, vid as u16);
    assert_eq!(u.instruction.as_deref(), Some("Open the maker's app"));
    assert_eq!(
        u.url.as_deref(),
        Some("https://example.com/arl?vid=FFF1&MTcu=myapp%3A%2F%2Fdone%3Fx%3D1#top")
    );
    let other = Review {
        token: 1,
        ..review.clone()
    };
    assert!(other.update(&data, None).is_none(), "another review's");
    let plain = weft_controller::im::fields(vec![
        (0, Value::Unsigned(0x7E57)),
        (2, Value::Utf8("http://example.com/x".into())),
    ]);
    assert_eq!(review.update(&plain, None).unwrap().url, None);
    assert_eq!(
        acl::expand_flow_url("https://e.com/a?b=1", Some("x")),
        "https://e.com/a?b=1"
    );
}
