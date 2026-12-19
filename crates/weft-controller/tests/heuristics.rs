//! What a client tells its user about a node's endpoints: the physical
//! device behind a plug-in or mounted load control, and the labels and
//! order of a multi-switch device's endpoints read from weft-node.

mod support;

use std::time::Duration;

use support::*;
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{Commissioned, Reply, Request};
use weft_controller::discovery::{Discriminator, Filter};
use weft_controller::fields::Attributes;
use weft_controller::heuristics::*;
use weft_controller::ids::descriptor;
use weft_im::AttributePath;
use weft_im::engine::model::Endpoint;
use weft_im::model::common::SemanticTag;

// The table of 5.1: the plug-in revision alone below 4 could be either,
// from 4 it is a plug-in, and any mounted listing is mounted.
// req: DEV-5.1-002
#[test]
fn on_off_plug_in_or_mounted() {
    let p = |l: &[(u32, u16)]| physical(l, Load::OnOff);
    assert_eq!(p(&[(ON_OFF_PLUG_IN, 3)]), Some(Physical::Either));
    assert_eq!(p(&[(ON_OFF_PLUG_IN, 2)]), Some(Physical::Either));
    assert_eq!(p(&[(ON_OFF_PLUG_IN, 4)]), Some(Physical::PlugIn));
    assert_eq!(
        p(&[(ON_OFF_PLUG_IN, 4), (MOUNTED_ON_OFF, 2)]),
        Some(Physical::Mounted)
    );
    assert_eq!(p(&[(MOUNTED_ON_OFF, 2)]), Some(Physical::Mounted));
    assert_eq!(p(&[(MOUNTED_ON_OFF, 1)]), Some(Physical::Mounted));
    assert_eq!(
        p(&[(ON_OFF_PLUG_IN, 3), (MOUNTED_ON_OFF, 1)]),
        Some(Physical::Mounted)
    );
    assert_eq!(p(&[(DIMMABLE_PLUG_IN, 5)]), None);
    assert_eq!(p(&[]), None);
}

// The table of 5.2: the same with the split at revision 5.
// req: DEV-5.2-002
#[test]
fn dimmable_plug_in_or_mounted() {
    let p = |l: &[(u32, u16)]| physical(l, Load::Dimmable);
    assert_eq!(p(&[(DIMMABLE_PLUG_IN, 4)]), Some(Physical::Either));
    assert_eq!(p(&[(DIMMABLE_PLUG_IN, 5)]), Some(Physical::PlugIn));
    assert_eq!(
        p(&[(DIMMABLE_PLUG_IN, 5), (MOUNTED_DIMMABLE, 2)]),
        Some(Physical::Mounted)
    );
    assert_eq!(p(&[(MOUNTED_DIMMABLE, 2)]), Some(Physical::Mounted));
    assert_eq!(p(&[(MOUNTED_DIMMABLE, 1)]), Some(Physical::Mounted));
    assert_eq!(
        p(&[(DIMMABLE_PLUG_IN, 4), (MOUNTED_DIMMABLE, 1)]),
        Some(Physical::Mounted)
    );
    assert_eq!(
        physical_any(&[(0x0100, 3), (DIMMABLE_PLUG_IN, 6)]),
        Some((Load::Dimmable, Physical::PlugIn))
    );
}

fn commission(w: &mut World) -> Commissioned {
    let now = w.now;
    let p = w.admins[0].params(ADMIN_VENDOR);
    let f = Filter {
        discriminator: Discriminator::Long(DISCRIMINATOR),
        vendor_product: None,
    };
    assert!(w.admins[0].commission(Target::Discover(f), PASSCODE, p, now));
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    (*r).expect("commissioned")
}

fn tag(ns: u8, t: u8, label: Option<&str>) -> SemanticTag {
    SemanticTag {
        mfg_code: None,
        namespace: ns,
        tag: t,
        label: label.map(|l| Some(l.to_string())),
    }
}

// A four-button switch whose endpoints carry Common Number tags out of
// endpoint order, one with a label: the client reads the Descriptors and
// presents the buttons by number, with each tag's text.
// req: DEV-6.6.4.2-002, DEV-6.6.4.2-003
#[test]
fn switch_endpoints_in_number_order() {
    let mut w = World::new();
    let now = w.now;
    let mut eps = Vec::new();
    for (key, n, label) in [
        (&b"b3"[..], 3u8, None),
        (b"b1", 1, Some("dim up")),
        (b"b4", 4, None),
        (b"b2", 2, None),
    ] {
        let e = Endpoint {
            device_types: vec![(0xFFF1_0003, 1)],
            tags: vec![tag(COMMON_NUMBER, n, label)],
            ..Default::default()
        };
        eps.push(w.node.expose(key, e, now).unwrap());
    }
    let c = commission(&mut w);
    let now = w.now;
    w.admins[0].connect(c.node_id, now);
    let Some(Event::Connected { session, .. }) = w.until(0, Duration::from_secs(30), |e| {
        matches!(e, Event::Connected { .. })
    }) else {
        panic!("no CASE")
    };
    let paths = vec![
        AttributePath {
            endpoint: None,
            ..AttributePath::new(0, descriptor::ID, descriptor::TAG_LIST)
        },
        AttributePath {
            endpoint: None,
            ..AttributePath::new(0, descriptor::ID, descriptor::DEVICE_TYPE_LIST)
        },
    ];
    let now = w.now;
    let id = w.admins[0]
        .request(session, Request::Read(paths), now)
        .unwrap();
    let Some(Event::Reply(_, Reply::Read(reports))) = w.until(
        0,
        Duration::from_secs(30),
        |e| matches!(e, Event::Reply(j, _) if *j == id),
    ) else {
        panic!("no read")
    };
    let mut a = Attributes::default();
    a.extend(&reports);
    let found: Vec<(u16, Vec<SemanticTag>)> = a
        .on_all(descriptor::ID, descriptor::TAG_LIST)
        .into_iter()
        .filter(|(e, _)| eps.contains(e))
        .map(|(e, v)| (e, tags(v)))
        .collect();
    assert_eq!(found.len(), 4);
    for (e, v) in a.on_all(descriptor::ID, descriptor::DEVICE_TYPE_LIST) {
        if eps.contains(&e) {
            assert_eq!(device_types(v), vec![(0xFFF1_0003, 1)]);
            assert_eq!(physical_any(&device_types(v)), None);
        }
    }
    let order = switch_order(&found);
    assert_eq!(
        order.iter().map(|s| s.number).collect::<Vec<_>>(),
        vec![Some(1), Some(2), Some(3), Some(4)]
    );
    assert_eq!(order[0].endpoint, eps[1]);
    assert_eq!(order[0].texts, vec!["dim up".to_string()]);
    assert_eq!(order[2].texts, vec!["3".to_string()]);
}
