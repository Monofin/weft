//! Terms and Conditions with a weft-node that requires them: during
//! commissioning, and again when the node asks for updated terms.

mod support;

use std::time::Duration;

use support::*;
use weft_controller::admin::{
    TermsUpdate, maintenance_url, set_tc_acknowledgements, terms_paths, terms_update,
};
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{Answer, Question, Reply, Terms};
use weft_controller::discovery::{Discriminator, Filter};
use weft_controller::fields::Attributes;
use weft_controller::ids::general_commissioning as gc;
use weft_im::engine::client::ClientEvent;
use weft_im::{InvokeResponse, Status};
use weft_node::runtime::Config as NodeConfig;

fn filter() -> Filter {
    Filter {
        discriminator: Discriminator::Long(DISCRIMINATOR),
        vendor_product: None,
    }
}

// req: CORE-5.5-021, CORE-5.5-022, CORE-5.5-027, CORE-5.7.4.2.1-005, CORE-5.7.4.2.1-006, CORE-5.7.4.2.1-007, CORE-5.7.4.2.1-011
#[test]
fn terms_during_commissioning_and_after_an_update() {
    let mut cfg = NodeConfig::new("eth0");
    cfg.terms = Some((2, 0b01));
    let mut w = World::configured(cfg);
    let now = w.now;
    let mut p = w.c().params(ADMIN_VENDOR);
    p.terms = Terms {
        supported: true,
        responses: None,
    };
    assert!(
        w.c()
            .commission(Target::Discover(filter()), PASSCODE, p, now)
    );
    let q = w.until(0, Duration::from_secs(60), |e| {
        matches!(e, Event::Question(_))
    });
    assert_eq!(q, Some(Event::Question(Question::Terms { min_version: 2 })));
    let now = w.now;
    w.c().answer(Answer::Terms(2, 0b11), now);
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!()
    };
    let c = (*r).unwrap();
    {
        let core = w.node.core();
        let t = core.terms.as_ref().unwrap();
        assert_eq!((t.accepted_version, t.acknowledgements), (2, 0b11));
    }
    // The manufacturer's update asks again, with a deadline.
    {
        let mut core = w.node.core();
        let t = core.terms.as_mut().unwrap();
        t.min_required_version = 3;
        t.acknowledgements_required = true;
        t.update_deadline = Some(86_400);
    }
    let now = w.now;
    w.c().connect(c.node_id, now);
    let Some(Event::Connected { session, .. }) = w.until(0, Duration::from_secs(30), |e| {
        matches!(e, Event::Connected { .. })
    }) else {
        panic!()
    };
    let now = w.now;
    w.c().subscribe(session, terms_paths(), 0, 60, now).unwrap();
    let Some(Event::Client(ClientEvent::Report { attributes, .. })) =
        w.until(0, Duration::from_secs(10), |e| {
            matches!(e, Event::Client(ClientEvent::Report { .. }))
        })
    else {
        panic!("no report")
    };
    let mut a = Attributes::default();
    a.extend(&attributes);
    let g = |x| a.get(0, gc::ID, x).unwrap();
    let u = terms_update(
        g(gc::TC_ACKNOWLEDGEMENTS_REQUIRED),
        g(gc::TC_MIN_REQUIRED_VERSION),
        g(gc::TC_UPDATE_DEADLINE),
    );
    assert_eq!(
        u,
        Some(TermsUpdate {
            min_version: 3,
            deadline: Some(86_400)
        })
    );
    // The user's new answers go back with SetTCAcknowledgements.
    let now = w.now;
    let id = w
        .c()
        .request(session, set_tc_acknowledgements(3, 0b01), now)
        .unwrap();
    let Some(Event::Reply(_, Reply::Invoke(Some(InvokeResponse::Command(r))))) = w.until(
        0,
        Duration::from_secs(30),
        |e| matches!(e, Event::Reply(j, _) if *j == id),
    ) else {
        panic!()
    };
    assert_eq!(
        weft_controller::fields::uint(r.fields.as_ref().unwrap(), 0),
        Some(0)
    );
    let core = w.node.core();
    let t = core.terms.as_ref().unwrap();
    assert_eq!(
        (t.accepted_version, t.acknowledgements_required),
        (3, false)
    );
}

// req: CORE-5.7.4.2.1-013
#[test]
fn terms_changed_points_to_the_maintenance_url() {
    let url = Some("https://example.com/maintain");
    assert_eq!(
        maintenance_url(Status::TERMS_AND_CONDITIONS_CHANGED, url),
        url
    );
    assert_eq!(maintenance_url(Status::FAILURE, url), None);
}
