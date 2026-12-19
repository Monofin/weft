//! Discovery as a commissioner: transports, the commissionable search,
//! pairing hints, operational nodes awaiting completion, and the
//! commissioner's own advertisement.

mod support;

use std::time::{Duration, Instant};

use support::*;
use weft_controller::commissioner::{Event, Target};
use weft_controller::discovery::{
    CommissionerAdvertisement, Discriminator, Filter, Guidance, OwnTransports, PairingStep,
    Transport, transports,
};
use weft_crypto::Drbg;
use weft_dnssd::matter::{CommissionableTxt, CommissionerTxt, OperationalTxt};
use weft_dnssd::{Responder, operational_service};
use weft_onboarding::{Capabilities, ManualCode, Passcode};

const ALL: OwnTransports = OwnTransports {
    ble: true,
    wifi_paf: true,
    nfc: true,
};

// req: CORE-5.4.3-003, CORE-5.4.3-005
#[test]
fn transports_both_sides_support_and_always_dns_sd() {
    assert_eq!(
        transports(Some(Capabilities::BLE), ALL),
        vec![Transport::DnsSd, Transport::Ble]
    );
    assert_eq!(
        transports(Some(Capabilities::ON_NETWORK), ALL),
        vec![Transport::DnsSd]
    );
    let none = OwnTransports {
        ble: false,
        wifi_paf: false,
        nfc: false,
    };
    assert_eq!(
        transports(Some(Capabilities::BLE | Capabilities::WIFI_PAF), none),
        vec![Transport::DnsSd]
    );
}

// req: CORE-5.4.3-004
#[test]
fn unknown_capabilities_search_everything_the_commissioner_has() {
    assert_eq!(
        transports(None, ALL),
        vec![Transport::DnsSd, Transport::Ble, Transport::WiFiPaf]
    );
}

// req: CORE-5.4.3.3-001
#[test]
fn filters_match_discriminator_mode_and_vendor() {
    let mut txt = CommissionableTxt {
        discriminator: Some(3840),
        mode: weft_dnssd::matter::CommissioningMode::Basic,
        ..Default::default()
    };
    let long = Filter {
        discriminator: Discriminator::Long(3840),
        vendor_product: Some((0xFFF1, 0x8000)),
    };
    let short = Filter {
        discriminator: Discriminator::Short(15),
        vendor_product: None,
    };
    assert!(long.matches(&txt) && short.matches(&txt));
    assert_eq!(
        long.browse_name().to_string(),
        "_L3840._sub._matterc._udp.local"
    );
    assert_eq!(
        short.browse_name().to_string(),
        "_S15._sub._matterc._udp.local"
    );
    txt.vendor_product = Some(weft_dnssd::matter::VendorProduct {
        vendor_id: 0xFFF2,
        product_id: None,
    });
    assert!(!long.matches(&txt));
    assert!(short.matches(&txt));
    txt.vendor_product = None;
    txt.mode = weft_dnssd::matter::CommissioningMode::Off;
    assert!(!short.matches(&txt));
}

// req: CORE-4.3.1.11-018
#[test]
fn pairing_hints_become_guidance() {
    let g = Guidance::new(1 << 0 | 1 << 8, Some("10"));
    assert_eq!(
        g.steps,
        vec![
            PairingStep::PowerCycle,
            PairingStep::PressResetSeconds(Some(10))
        ]
    );
    let g = Guidance::new(1 << 20, Some("3,2,10,4"));
    assert_eq!(
        g.steps,
        vec![PairingStep::PowerCycleTimes {
            times: Some(3),
            on_seconds: 2,
            within_seconds: 10,
            blinks: 4
        }]
    );
    let g = Guidance::new(1 << 22, Some("1,2,3,yellow,ON"));
    assert_eq!(
        g.steps,
        vec![PairingStep::PowerCycleUntilIndication {
            on_seconds: 1,
            off_seconds: 2,
            blinks: 3,
            color: Some("yellow".into()),
            starts_on: true
        }]
    );
    assert!(!g.has_unknown());
    let g = Guidance::new(1 << 22, Some("0,0,0,sequence,OFF"));
    assert!(matches!(
        &g.steps[0],
        PairingStep::PowerCycleUntilIndication { color: Some(c), starts_on: false, .. } if c == "sequence"
    ));
    let g = Guidance::new(1 << 4 | 1 << 30, Some("Hold the knob"));
    assert_eq!(
        g.steps[0],
        PairingStep::CustomInstruction("Hold the knob".into())
    );
    assert!(g.has_unknown());
    assert!(Guidance::uses_instruction(1 << 8));
    assert!(!Guidance::uses_instruction(1 << 0));
}

// req: CORE-4.3.3-002, CORE-4.3.3-007
#[test]
fn commissioner_discovery_privacy_controls() {
    let now = Instant::now();
    let txt = CommissionerTxt {
        device_name: Some("Living room TV".into()),
        ..Default::default()
    };
    let mut a = CommissionerAdvertisement {
        instance: "0123456789ABCDEF".into(),
        port: 5550,
        txt,
        enabled: true,
        until: Some(now + Duration::from_secs(600)),
        include_name: true,
    };
    let has_dn = |s: &weft_dnssd::ServiceSpec| s.txt.iter().any(|t| t.starts_with(b"DN="));
    assert!(has_dn(&a.service(now).unwrap()));
    a.include_name = false;
    assert!(!has_dn(&a.service(now).unwrap()));
    assert!(a.service(now + Duration::from_secs(600)).is_none());
    a.until = None;
    a.enabled = false;
    assert!(a.service(now).is_none());
}

// req: CORE-5.4.1.4-001, CORE-5.4.3-005
#[test]
fn commissions_from_a_manual_pairing_code() {
    let mut w = World::new();
    let code = ManualCode {
        short_discriminator: (DISCRIMINATOR >> 8) as u8,
        passcode: Passcode::new(PASSCODE).unwrap(),
        vendor_product: None,
    };
    let code = ManualCode::parse(&code.encode()).unwrap();
    let now = w.now;
    let p = w.c().params(ADMIN_VENDOR);
    let f = Filter::from_manual(&code);
    assert!(
        w.c()
            .commission(Target::Discover(f), code.passcode.value(), p, now)
    );
    let Some(Event::Found(c)) =
        w.until(0, Duration::from_secs(10), |e| matches!(e, Event::Found(_)))
    else {
        panic!("not found")
    };
    assert_eq!(c.txt.discriminator, Some(DISCRIMINATOR));
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!()
    };
    assert!(r.is_ok(), "{r:?}");
}

// req: CORE-4.3.2.7-003
#[test]
fn nodes_awaiting_completion_are_reported() {
    let mut now = Instant::now();
    let mut c = commissioner(now, b"ic");
    let mut r = Responder::new(
        weft_dnssd::matter::host_name(&[2, 0, 0, 0, 0, 9]).unwrap(),
        vec!["fe80::9".parse().unwrap()],
        now,
        Drbg::new(b"responder"),
    );
    let txt = OperationalTxt {
        incomplete_commissioning: Some(true),
        ..Default::default()
    };
    r.register(
        operational_service(0x1122_3344_5566_7788, 0x99, 5540, &txt).unwrap(),
        now,
    )
    .unwrap();
    c.watch_incomplete(now);
    let end = now + Duration::from_secs(10);
    let mut seen = None;
    while now < end && seen.is_none() {
        loop {
            let mut moved = false;
            while let Some(t) = r.poll_transmit() {
                moved = true;
                c.receive_mdns(&t.data, "[fe80::9%1]:5353".parse().unwrap(), now);
            }
            while let Some(t) = c.poll_mdns_transmit() {
                moved = true;
                r.receive(&t.data, "[fe80::2%1]:5353".parse().unwrap(), now);
            }
            if !moved {
                break;
            }
        }
        while let Some(e) = c.poll_event() {
            if let Event::AwaitingCompletion(o) = e {
                seen = Some(o);
            }
        }
        let next = [r.poll_timeout(), c.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(end)
            .min(end)
            .max(now + Duration::from_millis(1));
        now = next;
        r.handle_timeout(now);
        c.handle_timeout(now);
    }
    let o = seen.expect("IC node seen");
    assert_eq!(
        (o.compressed_fabric_id, o.node_id),
        (0x1122_3344_5566_7788, 0x99)
    );
    assert!(o.awaiting_completion());
}
