//! User Directed Commissioning (Core 5.3) between a Weft node as the
//! Commissionee and the controller's Commissioner.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use std::net::SocketAddr;
use std::time::Duration;

use support::wire::*;
use support::*;
use weft_controller::udc::{
    Commissioner, CommissionerEvent, Handling, PasscodeSource, commissioner_service, error_code,
};
use weft_dnssd::matter::CommissionerTxt;
use weft_message::{
    Destination, FixedHeader, MessageHeader, PayloadHeader, ProtocolId, SessionType,
};
use weft_node::udc::{
    self, CommissioneeEvent, CommissionerDeclaration, IdentificationDeclaration, TargetApp,
    UdcError,
};
use weft_onboarding::CommissioningFlow;

fn commissioner_addr() -> SocketAddr {
    "[fe80::99%1]:5550".parse().unwrap()
}

/// The node's datagrams, taken before the world carries them.
fn sent(w: &mut World) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut v = Vec::new();
    while let Some(t) = w.node.poll_transmit() {
        v.push((t.to, t.data));
    }
    v
}

fn to_node(w: &mut World, c: &mut Commissioner) {
    let now = w.now;
    while let Some((to, d)) = c.poll_transmit() {
        assert_eq!(to.ip(), node_addr().ip());
        w.node.receive(&d, commissioner_addr(), now).unwrap();
    }
}

fn identify(w: &mut World, c: &mut Commissioner, d: IdentificationDeclaration) -> String {
    let now = w.now;
    w.node.udc_identify(commissioner_addr(), d, now).unwrap();
    let out = sent(w);
    assert_eq!(out.len(), 1);
    let (to, data) = &out[0];
    assert_eq!(*to, commissioner_addr());
    c.receive(data, node_addr(), now).unwrap();
    udc::IdentificationDeclaration::decode(udc::parse(data).unwrap().1)
        .unwrap()
        .instance_name
}

fn setup() -> (World, Commissioner) {
    let mut w = World::new(CommissioningFlow::Standard);
    let mut d = drbg();
    let c = Commissioner::new(&mut d, true);
    // The node is commissionable from the start.
    w.advance(Duration::from_millis(1));
    (w, c)
}

// The Commissioner advertises its UDC port as a Commissioner Discovery
// service; the node sends its IdentificationDeclaration there, unsecured
// and unacknowledged, carrying its instance name and what lets the
// Commissioner skip discovery, and never its passcode. Up to four retries
// follow, each at least 100 ms after the last; the Commissioner acts on
// the first copy only.
// req: CORE-5.3.3-001, CORE-5.3.3-002, CORE-5.3.3-003, CORE-5.3.3-004, CORE-5.3.3-005, CORE-5.3.4-001, CORE-5.3.4-003, CORE-5.3.1-001, CORE-5.3.5.1.4-002
#[test]
fn the_node_identifies_itself_to_the_commissioner() {
    let (mut w, mut c) = setup();
    let txt = CommissionerTxt {
        commissioner_passcode: true,
        device_name: Some("TV".into()),
        ..Default::default()
    };
    let s = commissioner_service("0123456789ABCDEF", commissioner_addr().port(), &txt).unwrap();
    assert_eq!(s.service, "_matterd._udp");
    assert_eq!(s.port, 5550);
    let now = w.now;
    w.node
        .udc_identify(
            commissioner_addr(),
            IdentificationDeclaration::default(),
            now,
        )
        .unwrap();
    let out = sent(&mut w);
    assert_eq!(out.len(), 1);
    let (to, data) = out[0].clone();
    assert_eq!(to, commissioner_addr());
    let fixed = FixedHeader::parse(&data).unwrap();
    let (h, n) = MessageHeader::decode(&data).unwrap();
    assert_eq!(h.session_id, 0);
    assert_eq!(h.session_type, SessionType::Unicast);
    assert_eq!(fixed.security_flags & 0x03, 0, "session type 0");
    assert_eq!(h.source, None, "no S flag");
    assert_eq!(h.destination, Destination::None, "DSIZ 0");
    let (ph, m) = PayloadHeader::decode(&data[n..]).unwrap();
    assert_eq!(ph.protocol, ProtocolId::USER_DIRECTED_COMMISSIONING);
    assert_eq!(ph.opcode, udc::IDENTIFICATION_DECLARATION);
    assert!(ph.initiator && !ph.reliable);
    let d = IdentificationDeclaration::decode(&data[n + m..]).unwrap();
    let (adv, _) = w.commissionable().unwrap();
    assert_eq!(d.instance_name, adv.instance);
    assert_eq!(d.port, Some(adv.port));
    assert_eq!((d.vendor_id, d.product_id), (Some(0xFFF1), Some(0x8000)));
    // Nothing private: the passcode is in it in no form.
    let pc = PASSCODE.to_string();
    assert!(!data.windows(pc.len()).any(|x| x == pc.as_bytes()));
    assert!(!data.windows(4).any(|x| x == PASSCODE.to_le_bytes()));

    c.receive(&data, node_addr(), now).unwrap();
    assert_eq!(
        c.take_events(),
        vec![CommissionerEvent::Identified {
            instance: adv.instance.clone()
        }]
    );
    // Retries: four, 100 ms apart, then none; the copies change nothing.
    let mut times = Vec::new();
    for step in 1..=10 {
        let t = now + Duration::from_millis(50 * step);
        w.node.handle_timeout(t).unwrap();
        for (to, d) in sent(&mut w) {
            assert_eq!(to, commissioner_addr());
            assert_eq!(
                udc::IdentificationDeclaration::decode(udc::parse(&d).unwrap().1).unwrap(),
                IdentificationDeclaration::decode(udc::parse(&data).unwrap().1).unwrap()
            );
            c.receive(&d, node_addr(), t).unwrap();
            times.push(t);
        }
    }
    assert_eq!(times.len(), 4);
    let mut last = now;
    for t in times {
        assert!(t - last >= Duration::from_millis(100));
        last = t;
    }
    assert!(c.take_events().is_empty());
}

// The Commissioner shows a passcode dialog and, as the node asked, tells
// it so at the port it named; the node then shows its passcode. Errors
// reach it the same way.
// req: CORE-5.3.4-002, CORE-5.3.5.1.4-006, CORE-5.3.6.1-001, CORE-5.3.6.1-002
#[test]
fn a_shown_passcode_dialog_is_declared_to_the_node() {
    let (mut w, mut c) = setup();
    let inst = identify(
        &mut w,
        &mut c,
        IdentificationDeclaration {
            cd_upon_passcode_dialog: true,
            passcode_length: Some(8),
            ..Default::default()
        },
    );
    assert!(c.may_prompt_passcode(&inst));
    assert_eq!(c.passcode_length(&inst), Some(8));
    assert_eq!(c.request(&inst).unwrap().reply_to(), node_addr());
    let now = w.now;
    c.passcode_dialog_shown(&inst, now).unwrap();
    to_node(&mut w, &mut c);
    assert_eq!(
        w.node.take_udc_events(),
        vec![CommissioneeEvent::ShowPasscode {
            from: commissioner_addr()
        }]
    );
    c.error(&inst, error_code::PASE_AUTHENTICATION_FAILED, now)
        .unwrap();
    to_node(&mut w, &mut c);
    assert_eq!(
        w.node.take_udc_events(),
        vec![CommissioneeEvent::Error {
            from: commissioner_addr(),
            code: 3
        }]
    );
    // Only the codes the table defines are sent.
    let bad = CommissionerDeclaration {
        error_code: Some(17),
        ..Default::default()
    };
    assert_eq!(bad.encode(), Err(UdcError::Malformed));
    for code in 0..=16 {
        let d = CommissionerDeclaration {
            error_code: Some(code),
            ..Default::default()
        };
        assert_eq!(CommissionerDeclaration::decode(&d.encode().unwrap()), Ok(d));
    }
}

// With NoPasscode the Commissioner puts up no dialog; it tells the node a
// passcode is needed, and that no app was found for it. Its candidate
// content apps are cut to the node's TargetAppList.
// req: CORE-5.3.5.1.4-003, CORE-5.3.5.1.4-004, CORE-5.3.5.1.4-005, CORE-5.3.5.1.2-001
#[test]
fn no_passcode_means_no_dialog_and_a_declaration_instead() {
    let (mut w, mut c) = setup();
    let inst = identify(
        &mut w,
        &mut c,
        IdentificationDeclaration {
            no_passcode: true,
            target_apps: vec![
                TargetApp {
                    vendor_id: Some(0x1111),
                    product_id: None,
                },
                TargetApp {
                    vendor_id: Some(0x2222),
                    product_id: Some(7),
                },
            ],
            ..Default::default()
        },
    );
    assert!(!c.may_prompt_passcode(&inst));
    assert_eq!(
        c.content_app_vendors(&inst, &[0x1111, 0x3333, 0x2222]),
        vec![0x1111, 0x2222]
    );
    let now = w.now;
    c.passcode_needed(&inst, true, now).unwrap();
    to_node(&mut w, &mut c);
    assert_eq!(
        w.node.take_udc_events(),
        vec![CommissioneeEvent::PasscodeNeeded {
            from: commissioner_addr(),
            no_apps_found: true
        }]
    );
}

// The Commissioner-generated passcode: the node asks for it, the
// Commissioner shows it and says how long it is, the user types it into
// the node, which takes it for PASE and says it is ready; only then may
// the Commissioner start, and PASE with that passcode succeeds. The two
// exclusive pairs of flags are refused.
// req: CORE-5.3.5.1.4-007, CORE-5.3.5.1.4-008, CORE-5.3.5.1.4-009, CORE-5.3.6.1-003, CORE-5.3.6.1-004
#[test]
fn the_commissioner_generated_passcode_flow() {
    let (mut w, mut c) = setup();
    let inst = identify(
        &mut w,
        &mut c,
        IdentificationDeclaration {
            commissioner_passcode: true,
            ..Default::default()
        },
    );
    assert!(!c.may_commission(&inst), "not before the node is ready");
    assert!(!c.may_prompt_passcode(&inst));
    let now = w.now;
    let mut d = drbg();
    c.show_passcode(&inst, true, &mut d, now).unwrap();
    to_node(&mut w, &mut c);
    assert_eq!(
        w.node.take_udc_events(),
        vec![CommissioneeEvent::EnterCommissionerPasscode {
            from: commissioner_addr(),
            length: Some(8),
            qr_code: true
        }]
    );
    // A declaration saying the user has not entered it yet changes
    // nothing.
    let not_yet = IdentificationDeclaration {
        commissioner_passcode: true,
        commissioner_passcode_ready: false,
        passcode_length: Some(8),
        ..Default::default()
    };
    let now = w.now;
    w.node
        .udc_identify(commissioner_addr(), not_yet, now)
        .unwrap();
    for (_, data) in sent(&mut w) {
        c.receive(&data, node_addr(), now).unwrap();
    }
    assert!(!c.may_commission(&inst));
    c.take_events();
    // The user types it in.
    w.node.take_udc_events();
    let p = c.show_passcode(&inst, false, &mut d, now).unwrap();
    to_node(&mut w, &mut c);
    w.node.udc_commissioner_passcode(p.value(), now).unwrap();
    for (to, data) in sent(&mut w) {
        if to == commissioner_addr() {
            c.receive(&data, node_addr(), now).unwrap();
        }
    }
    assert_eq!(
        c.take_events(),
        vec![CommissionerEvent::Ready {
            instance: inst.clone()
        }]
    );
    assert!(c.may_commission(&inst));
    let a = w.admin();
    assert!(
        w.pase(a, PASSCODE).is_none(),
        "the old passcode no longer works"
    );
    assert!(w.pase(a, p.value()).is_some(), "the shown one does");

    let both = IdentificationDeclaration {
        instance_name: "0123456789ABCDEF".into(),
        cd_upon_passcode_dialog: true,
        commissioner_passcode: true,
        ..Default::default()
    };
    assert_eq!(both.encode(), Err(UdcError::Exclusive));
    let both = CommissionerDeclaration {
        passcode_dialog_displayed: true,
        commissioner_passcode: true,
        ..Default::default()
    };
    assert_eq!(both.encode(), Err(UdcError::Exclusive));
}

// A Commissioner offering a fixed passcode lets the user change it, reset
// it and turn it off; one that offers none says so.
// req: CORE-5.3.5.1.4-001
#[test]
fn the_fixed_passcode_is_the_users_to_change() {
    let (mut w, mut c) = setup();
    let mut d = drbg();
    assert_eq!(c.passcodes.source(), &PasscodeSource::Dynamic);
    c.passcodes.set_fixed(24681357).unwrap();
    assert_eq!(c.passcodes.next(&mut d).value(), 24681357);
    assert!(
        c.passcodes.set_fixed(11111111).is_err(),
        "not a valid passcode"
    );
    let r = c.passcodes.reset_fixed(&mut d);
    assert_ne!(r.value(), 24681357);
    assert_eq!(c.passcodes.next(&mut d), r);
    c.passcodes.disable_fixed();
    assert_ne!(c.passcodes.next(&mut d), c.passcodes.next(&mut d));

    let mut plain = Commissioner::new(&mut d, false);
    let _ = identify(
        &mut w,
        &mut plain,
        IdentificationDeclaration {
            commissioner_passcode: true,
            ..Default::default()
        },
    );
    to_node(&mut w, &mut plain);
    assert_eq!(
        w.node.take_udc_events(),
        vec![CommissioneeEvent::Error {
            from: commissioner_addr(),
            code: error_code::COMMISSIONER_PASSCODE_NOT_SUPPORTED
        }]
    );
}

// Both sides limit the rate of new messages (retries not counted) and let
// the user turn handling off for a while or until turned on again.
// req: CORE-5.3.1-002, CORE-5.3.1-003
#[test]
fn both_sides_rate_limit_and_can_be_turned_off() {
    let (mut w, mut c) = setup();
    let now = w.now;
    // The Commissioner: 20 new declarations in 10 minutes, then no more.
    for i in 0..21u32 {
        let d = IdentificationDeclaration {
            instance_name: format!("{i:016X}"),
            ..Default::default()
        };
        let f = udc::frame(
            i,
            i as u16,
            udc::IDENTIFICATION_DECLARATION,
            &d.encode().unwrap(),
        );
        let r = c.receive(&f, node_addr(), now);
        if i < 20 {
            assert_eq!(r, Ok(()));
        } else {
            assert_eq!(r, Err(UdcError::RateLimited));
        }
    }
    let later = now + Duration::from_secs(601);
    let d = IdentificationDeclaration {
        instance_name: "FFFFFFFFFFFFFFFF".into(),
        ..Default::default()
    };
    let f = udc::frame(
        99,
        99,
        udc::IDENTIFICATION_DECLARATION,
        &d.encode().unwrap(),
    );
    c.limit
        .set_handling(Handling::DisabledUntil(later + Duration::from_secs(60)));
    assert_eq!(c.receive(&f, node_addr(), later), Err(UdcError::Disabled));
    assert_eq!(
        c.receive(&f, node_addr(), later + Duration::from_secs(60)),
        Ok(())
    );
    // The node: turned off, it neither sends nor takes declarations.
    w.node.udc().limit.set_handling(Handling::Disabled);
    assert_eq!(
        w.node.udc_identify(
            commissioner_addr(),
            IdentificationDeclaration::default(),
            now
        ),
        Err(UdcError::Disabled)
    );
    let cd = CommissionerDeclaration {
        passcode_dialog_displayed: true,
        ..Default::default()
    };
    let f = udc::frame(5, 5, udc::COMMISSIONER_DECLARATION, &cd.encode().unwrap());
    w.node.receive(&f, commissioner_addr(), now).unwrap();
    assert!(w.node.take_udc_events().is_empty());
    w.node.udc().limit.set_handling(Handling::Enabled);
    w.node.receive(&f, commissioner_addr(), now).unwrap();
    assert_eq!(w.node.take_udc_events().len(), 1);
    // And it sends at most 20 new declarations in 10 minutes.
    let mut ok = 0;
    for _ in 0..25 {
        if w.node
            .udc_identify(
                commissioner_addr(),
                IdentificationDeclaration::default(),
                now,
            )
            .is_ok()
        {
            ok += 1;
        }
    }
    assert_eq!(ok, 19, "one of the 20 went to the declaration above");
}
