//! Administrator Assisted Commissioning (Core 5.6) driven by the current
//! Administrator against a Weft node.

#[path = "../../weft-node/tests/support/mod.rs"]
mod support;

use support::wire::*;
use support::*;
use weft_controller::aac::{
    Ecm, EcmNodes, MAX_WINDOW_SECONDS, Presentation, Presented, TIMED_INVOKE_MS, basic_window,
    revoke,
};
use weft_im::engine::client::ClientEvent;
use weft_im::*;
use weft_message::SessionHandle;
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, ManualCode, Passcode, parse_qr,
};
use weft_tlv::Value;

fn commissioned() -> (World, usize, SessionHandle) {
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, NODE);
    (w, a, c)
}

fn succeeded(ev: &[ClientEvent]) -> bool {
    ev.iter().any(|e| {
        matches!(e, ClientEvent::InvokeResponse(_, InvokeResponse::Status(s))
            if s.status.status == Status::SUCCESS)
    })
}

fn bytes_of(v: &Value, out: &mut Vec<Vec<u8>>) {
    match v {
        Value::Bytes(b) => out.push(b.clone()),
        Value::Structure(f) | Value::List(f) | Value::Array(f) => {
            for x in f {
                bytes_of(&x.value, out);
            }
        }
        _ => {}
    }
}

// The current Administrator opens an enhanced window over its CASE session
// with a fresh random passcode, sending only the verifier; a second
// Administrator then commissions the node onto its own fabric with the
// passcode shown to it.
// req: CORE-5.6.1-001, CORE-5.6.3-002, CORE-5.6.3-003, CORE-5.6.3.1-008, CORE-5.6.3.1-009
#[test]
fn enhanced_window_lets_a_new_administrator_join() {
    let (mut w, a, c) = commissioned();
    let disc = Discriminator::new(0x0ABC).unwrap();
    let ecm = Ecm::new(&mut w.drbg, disc, 300, 1000).unwrap();
    let other = Ecm::new(&mut w.drbg, disc, 300, 1000).unwrap();
    assert_ne!(ecm.passcode(), other.passcode(), "a new passcode each time");
    assert!(Passcode::new(ecm.passcode().value()).is_ok());

    // Nothing sent carries the passcode in any form.
    let cmd = ecm.open_window(0);
    let p = ecm.passcode().value();
    let mut blobs = Vec::new();
    bytes_of(cmd.data.fields.as_ref().unwrap(), &mut blobs);
    for blob in &blobs {
        assert!(!blob.windows(4).any(|x| x == p.to_le_bytes()));
        assert!(!blob.windows(4).any(|x| x == p.to_be_bytes()));
    }
    if let Some(Value::Structure(f)) = &cmd.data.fields {
        assert!(f.iter().all(|e| e.value != Value::Unsigned(p.into())));
    }

    let ev = w.invoke_commands(a, c, vec![cmd], Some(TIMED_INVOKE_MS));
    assert!(succeeded(&ev), "{ev:?}");
    let (_, txt) = w.commissionable().expect("advertised");
    assert_eq!(txt.discriminator, Some(0x0ABC));

    // The payload the new Administrator receives carries the same passcode
    // and discriminator the window was opened with.
    let shown = ecm.present(
        Presentation {
            display: true,
            audio: false,
        },
        EcmNodes::Single {
            vendor_id: 0xFFF1,
            product_id: 0x8000,
        },
    );
    let Some(Presented::ManualCode(code)) = shown.first() else {
        panic!("{shown:?}")
    };
    let m = ManualCode::parse(code).unwrap();
    assert_eq!(m.passcode.value(), p);
    assert_eq!(m.short_discriminator, disc.short());
    let Some(Presented::QrCode(qr)) = shown.get(1) else {
        panic!("{shown:?}")
    };
    let q = &parse_qr(qr).unwrap()[0];
    assert_eq!(q.passcode.value(), p);
    assert_eq!(q.discriminator.value(), 0x0ABC);

    let b = w.admin();
    assert!(
        w.pase(b, PASSCODE).is_none(),
        "the factory passcode is not open"
    );
    let s = w
        .pase(b, m.passcode.value())
        .expect("PASE with the ECM passcode");
    let root = OtherRoot::new(&mut w.drbg);
    let fabric = w.add_noc_other(b, s, &root, 0x2222);
    assert!(fabric >= 2);
}

// The basic method also goes over the current Administrator's CASE
// session, opening the node's own passcode; revoking closes it again.
// req: CORE-5.6.2-001
#[test]
fn basic_window_opens_the_factory_passcode() {
    let (mut w, a, c) = commissioned();
    assert!(w.commissionable().is_none());
    assert!(basic_window(0, 179).is_none() && basic_window(0, 901).is_none());
    let ev = w.invoke_commands(
        a,
        c,
        vec![basic_window(0, 180).unwrap()],
        Some(TIMED_INVOKE_MS),
    );
    assert!(succeeded(&ev), "{ev:?}");
    assert!(w.commissionable().is_some());
    let ev = w.invoke_commands(a, c, vec![revoke(0)], Some(TIMED_INVOKE_MS));
    assert!(succeeded(&ev), "{ev:?}");
    assert!(w.commissionable().is_none());
    let ev = w.invoke_commands(
        a,
        c,
        vec![basic_window(0, 180).unwrap()],
        Some(TIMED_INVOKE_MS),
    );
    assert!(succeeded(&ev), "{ev:?}");
    let b = w.admin();
    assert!(w.pase(b, PASSCODE).is_some());
}

// The onboarding payload of an ECM window: the node's own IDs for one
// node, zeros and a device count for several, the standard flow, IP
// discovery only, and the timeout when shorter than the longest.
// req: CORE-5.6.3.1-003, CORE-5.6.3.1-004, CORE-5.6.3.1-005, CORE-5.6.3.1-006, CORE-5.6.3.1-007, CORE-5.6.3.1-010, CORE-5.6.3.1-011
#[test]
fn qr_payload_follows_the_ecm_rules() {
    let mut d = drbg();
    let disc = Discriminator::new(0x0F00).unwrap();
    assert!(
        Ecm::new(&mut d, disc, 179, 1000).is_none(),
        "under 3 minutes"
    );
    assert!(
        Ecm::new(&mut d, disc, 901, 1000).is_none(),
        "over 15 minutes"
    );
    let ecm = Ecm::new(&mut d, disc, 240, 1000).unwrap();
    let one = ecm.qr_payload(EcmNodes::Single {
        vendor_id: 0xFFF1,
        product_id: 0x8001,
    });
    let q = &parse_qr(&one.to_qr_string().unwrap()).unwrap()[0];
    assert_eq!((q.vendor_id, q.product_id), (0xFFF1, 0x8001));
    assert_eq!(q.flow, CommissioningFlow::Standard);
    assert_eq!(q.capabilities, Capabilities::ON_NETWORK);
    assert_eq!(q.extensions.number_of_devices, None);
    assert_eq!(q.extensions.commissioning_timeout, Some(240));
    assert_eq!(q.passcode, *ecm.passcode());
    assert_eq!(q.discriminator, disc);

    let many = ecm.qr_payload(EcmNodes::Several(3));
    let q = &parse_qr(&many.to_qr_string().unwrap()).unwrap()[0];
    assert_eq!((q.vendor_id, q.product_id), (0, 0));
    assert_eq!(q.extensions.number_of_devices, Some(3));
    assert_eq!(q.capabilities, Capabilities::ON_NETWORK);

    // A window of the full fifteen minutes carries no timeout element.
    let full = Ecm::new(&mut d, disc, MAX_WINDOW_SECONDS, 1000).unwrap();
    let q = full.qr_payload(EcmNodes::Several(2));
    assert_eq!(q.extensions.commissioning_timeout, None);
}

// With a display the manual code (11 digits, no IDs) and the QR code are
// shown; with only audio the manual code is spoken digit by digit, and can
// be spoken again on request.
// req: CORE-5.6.3.1-001, CORE-5.6.3.1-002, CORE-5.6.3.1-012, CORE-5.6.3.1-013
#[test]
fn presentation_depends_on_the_administrator() {
    let mut d = drbg();
    let ecm = Ecm::new(&mut d, Discriminator::new(0x0123).unwrap(), 600, 1000).unwrap();
    let nodes = EcmNodes::Single {
        vendor_id: 0xFFF1,
        product_id: 1,
    };
    let shown = ecm.present(
        Presentation {
            display: true,
            audio: true,
        },
        nodes,
    );
    let Some(Presented::ManualCode(code)) = shown.first() else {
        panic!("{shown:?}")
    };
    let digits: String = code.chars().filter(char::is_ascii_digit).collect();
    assert_eq!(digits.len(), 11);
    assert_eq!(ManualCode::parse(code).unwrap().vendor_product, None);
    assert!(matches!(shown.get(1), Some(Presented::QrCode(_))));

    let audio = Presentation {
        display: false,
        audio: true,
    };
    let spoken = ecm.present(audio, nodes);
    let [Presented::Voice(words)] = spoken.as_slice() else {
        panic!("{spoken:?}")
    };
    assert_eq!(words.concat(), digits);
    assert_eq!(ecm.present(audio, nodes), spoken, "repeated on request");
    assert!(
        ecm.present(
            Presentation {
                display: false,
                audio: false
            },
            nodes
        )
        .is_empty()
    );
}
