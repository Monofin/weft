//! Service Area (App 1.17): the times of the Progress entries the thing
//! reports.

mod support;

use support::NODE;
use support::wire::*;
use weft_node::app::Device;
use weft_node::app::operational_state as os;
use weft_node::app::service_area::{self as sa, Area, Config, Map, attr, status};
use weft_onboarding::CommissioningFlow;
use weft_tlv::{Element, Value};

fn robot() -> Device {
    let maps = vec![Map::new(1, "Ground floor")];
    let areas = vec![
        Area::named(10, "Kitchen").on(1),
        Area::named(11, "Hall").on(1),
    ];
    let mut c = Config::all(maps, areas);
    c.operation = Some(os::ID);
    Device::new()
        .with_operational_state(os::Config::new())
        .with_service_area(c)
}

struct T {
    w: World,
    a: usize,
    c: weft_message::SessionHandle,
    n: u16,
}

fn setup() -> T {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    let (_, clusters) = w.node.device(robot()).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"thing", e, now).unwrap();
    T { w, a, c, n }
}

fn u(n: u64) -> Value {
    Value::Unsigned(n)
}

fn array(items: Vec<Value>) -> Value {
    Value::Array(items.into_iter().map(Element::anonymous).collect())
}

fn entry(area: u32, st: u8, total: Value, estimated: Value) -> Value {
    support::fields(&[
        (0, u(area.into())),
        (1, u(st.into())),
        (2, total),
        (3, estimated),
    ])
}

impl T {
    fn report(&mut self, v: Value) {
        let now = self.w.now;
        self.w
            .node
            .report_attribute(b"thing", sa::ID, attr::PROGRESS, v, now)
            .unwrap();
        self.w.pump();
    }

    fn progress(&mut self) -> Value {
        let (a, c, n) = (self.a, self.c, self.n);
        self.w.read_at(a, c, n, sa::ID, attr::PROGRESS).unwrap()
    }
}

// Times beyond what the 32-bit fields carry come out as null, for both
// the total operational time and the estimate.
// req: APP-1.17.5.1.2-021, APP-1.17.5.1.2-024
#[test]
fn times_too_long_for_the_fields_are_null() {
    let mut t = setup();
    let huge = u(u64::from(u32::MAX) + 1);
    t.report(array(vec![
        entry(10, status::COMPLETED, huge.clone(), u(60)),
        entry(11, status::PENDING, Value::Null, huge),
    ]));
    assert_eq!(
        t.progress(),
        array(vec![
            entry(10, status::COMPLETED, Value::Null, u(60)),
            entry(11, status::PENDING, Value::Null, Value::Null),
        ])
    );
    // The largest value that fits is kept as it is.
    let max = u(u32::MAX.into());
    t.report(array(vec![entry(
        10,
        status::COMPLETED,
        max.clone(),
        u(60),
    )]));
    assert_eq!(
        t.progress(),
        array(vec![entry(10, status::COMPLETED, max, u(60))])
    );
}

// Once an entry has an estimate, revised estimates for the same areas are
// not taken, but one that becomes unknown or too long is null; a list
// laid out anew brings its own.
// req: APP-1.17.5.1.2-024, APP-1.17.5.1.2-025
#[test]
fn estimates_stay_until_the_list_is_laid_out_anew() {
    let mut t = setup();
    // At first unknown, then known: taken.
    t.report(array(vec![
        entry(10, status::PENDING, Value::Null, Value::Null),
        entry(11, status::PENDING, Value::Null, Value::Null),
    ]));
    t.report(array(vec![
        entry(10, status::OPERATING, Value::Null, u(300)),
        entry(11, status::PENDING, Value::Null, u(200)),
    ]));
    // Revised: the first estimates stay, the status and total move on.
    t.report(array(vec![
        entry(10, status::COMPLETED, u(320), u(310)),
        entry(11, status::OPERATING, Value::Null, u(250)),
    ]));
    assert_eq!(
        t.progress(),
        array(vec![
            entry(10, status::COMPLETED, u(320), u(300)),
            entry(11, status::OPERATING, Value::Null, u(200)),
        ])
    );
    // An estimate no longer known, or too long for the field, is null
    // all the same.
    t.report(array(vec![
        entry(10, status::COMPLETED, u(320), Value::Null),
        entry(
            11,
            status::OPERATING,
            Value::Null,
            u(u64::from(u32::MAX) + 1),
        ),
    ]));
    assert_eq!(
        t.progress(),
        array(vec![
            entry(10, status::COMPLETED, u(320), Value::Null),
            entry(11, status::OPERATING, Value::Null, Value::Null),
        ])
    );
    // Another set of areas: a new list, with new estimates.
    t.report(array(vec![entry(11, status::PENDING, Value::Null, u(90))]));
    assert_eq!(
        t.progress(),
        array(vec![entry(11, status::PENDING, Value::Null, u(90))])
    );
}
