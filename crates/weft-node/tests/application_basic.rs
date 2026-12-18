//! Application Basic (App 6.3) on a Content App endpoint, end to end.

mod media_harness;
mod support;

use media_harness::*;
use weft_im::*;
use weft_node::app::Device;
use weft_node::app::application_basic::{self as ab, Application, ApplicationStatus, Config, attr};

fn full() -> Config {
    Config {
        vendor_name: Some("Acme".into()),
        vendor_id: Some(0xFFF1),
        product_id: Some(0x8001),
        allowed_vendors: vec![0xFFF1, 0xFFF2],
        status: ApplicationStatus::ActiveHidden,
        ..Config::new("Acme Video", "1.2.3", Application::new(0, "AcmeVideo"))
    }
}

// The app's vendor, name, product, catalog entry, version and allowed
// vendors as configured; the optional ones only when given.
// req: APP-6.3.1-001, APP-6.3.4.2.1-001, APP-6.3.4.2.1-002, APP-6.3.4.2.2-001, APP-6.3.4.2.2-003, APP-6.3.5.1-001, APP-6.3.5.2-001, APP-6.3.5.3-001, APP-6.3.5.4-001, APP-6.3.5.5-001, APP-6.3.5.7-001
#[test]
fn identification_attributes() {
    let mut t = setup(Device::new().with_application_basic(full()));
    assert_eq!(t.rd(ab::ID, CLUSTER_REVISION), u(1));
    assert_eq!(t.rd(ab::ID, attr::VENDOR_NAME), s("Acme"));
    assert_eq!(t.rd(ab::ID, attr::VENDOR_ID), u(0xFFF1));
    assert_eq!(t.rd(ab::ID, attr::APPLICATION_NAME), s("Acme Video"));
    assert_eq!(t.rd(ab::ID, attr::PRODUCT_ID), u(0x8001));
    let app = t.rd(ab::ID, attr::APPLICATION);
    assert_eq!(get(&app, 0), Some(&u(0)));
    assert_eq!(get(&app, 1), Some(&s("AcmeVideo")));
    assert_eq!(t.rd(ab::ID, attr::APPLICATION_VERSION), s("1.2.3"));
    assert_eq!(
        t.rd(ab::ID, attr::ALLOWED_VENDOR_LIST),
        list(vec![u(0xFFF1), u(0xFFF2)])
    );
    assert_eq!(t.rd(ab::ID, attr::STATUS), u(2));

    let mut t = setup(Device::new().with_application_basic(Config::new(
        "Tiny",
        "1",
        Application::new(0xFFF1, "123456-5433"),
    )));
    for a in [attr::VENDOR_NAME, attr::VENDOR_ID, attr::PRODUCT_ID] {
        assert!(!t.listed(ab::ID, a));
        assert_eq!(t.try_rd(ab::ID, a), Err(Status::UNSUPPORTED_ATTRIBUTE));
    }
    assert_eq!(t.rd(ab::ID, attr::STATUS), u(0));
    // Names beyond their limits are refused at build.
    let w = support::wire::World::new(weft_onboarding::CommissioningFlow::Standard);
    let long = Config::new(&"x".repeat(257), "1", Application::new(0, "a"));
    assert!(
        w.node
            .device(Device::new().with_application_basic(long))
            .is_err()
    );
}

// Status follows the app's reports, any of the four values, and nothing
// else.
// req: APP-6.3.5.6-001
#[test]
fn status_follows_the_app() {
    let mut t = setup(Device::new().with_application_basic(full()));
    for v in [1, 3, 0] {
        assert!(t.report(ab::ID, attr::STATUS, u(v)));
        assert_eq!(t.rd(ab::ID, attr::STATUS), u(v));
    }
    assert!(!t.report(ab::ID, attr::STATUS, u(4)));
    assert!(!t.report(ab::ID, attr::APPLICATION_NAME, s("Other")));
    assert_eq!(t.rd(ab::ID, attr::STATUS), u(0));
}
