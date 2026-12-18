//! Factory data and provisioning: the record a device ships with, and the
//! onboarding payload printed on it.

mod support;

use support::wire::World;
use support::*;
use weft_crypto::spake2p::VerifierValues;
use weft_node::factory::{FactoryData, Provision, provision};
use weft_onboarding::{CommissioningFlow, Discriminator, Passcode, parse_qr};

fn provisioned(flow: CommissioningFlow) -> (FactoryData, weft_onboarding::Payload) {
    provision(
        Provision {
            info: info(),
            attestation: attestation(),
            flow,
            passcode: Some(Passcode::new(34567890).unwrap()),
            discriminator: Some(Discriminator::new(1234).unwrap()),
            iterations: 1000,
            supported_fabrics: 5,
        },
        &mut drbg(),
    )
    .unwrap()
}

/// The two Custom Flow bits of a packed payload: after the 3-bit
/// version, the Vendor ID and the Product ID (5.1.3.1).
fn flow_bits(p: &weft_onboarding::Payload) -> u8 {
    let packed = p.pack().unwrap();
    let bit = |i: usize| (packed[i / 8] >> (i % 8)) & 1;
    bit(35) | (bit(36) << 1)
}

// req: CORE-5.7.1-003, CORE-5.7.2-007, CORE-5.7.3-006
#[test]
fn the_payload_carries_the_device_flow() {
    for (flow, bits) in [
        (CommissioningFlow::Standard, 0),
        (CommissioningFlow::UserIntent, 1),
        (CommissioningFlow::Custom, 2),
    ] {
        let (data, payload) = provisioned(flow);
        assert_eq!(data.commissioning.flow, flow);
        assert_eq!(payload.flow, flow);
        assert_eq!(flow_bits(&payload), bits, "{flow:?}");
        let qr = payload.to_qr_string().unwrap();
        assert_eq!(parse_qr(&qr).unwrap()[0].flow, flow);
    }
}

// req: CORE-5.1.7-009, CORE-5.1.7-010
#[test]
fn the_record_keeps_the_verifier_and_never_the_passcode() {
    let (data, payload) = provisioned(CommissioningFlow::Standard);
    let rec = data.encode();
    let back = FactoryData::decode(&rec).unwrap();
    let c = &back.commissioning;
    assert_eq!(c.discriminator.value(), 1234);
    let derived = VerifierValues::derive(payload.passcode.value(), &c.pbkdf).unwrap();
    assert_eq!(&derived.to_bytes()[..], &c.verifier.to_bytes()[..]);
    assert!(c.pbkdf.salt.len() >= 16);
    // The passcode is nowhere in the record, in any byte order.
    let p = payload.passcode.value();
    for needle in [p.to_le_bytes(), p.to_be_bytes()] {
        assert!(!rec.windows(4).any(|w| w == needle));
    }
    assert!(!rec.windows(8).any(|w| w == b"34567890"));
}

// req: CORE-5.7.2-002
#[test]
fn a_user_intent_device_waits_for_the_user_before_announcing() {
    let mut w = World::new(CommissioningFlow::UserIntent);
    let a = w.admin();
    assert!(w.commissionable().is_none());
    assert!(w.pase(a, PASSCODE).is_none());
    let now = w.now;
    assert!(w.node.open_window_by_user(now).unwrap());
    assert!(w.commissionable().is_some());
    assert!(w.pase(a, PASSCODE).is_some());
}

// req: CORE-5.7.1-002, CORE-13.6.2-003
#[test]
fn a_custom_flow_device_does_not_announce_at_power_on_but_a_standard_one_does() {
    let w = World::new(CommissioningFlow::Custom);
    assert!(w.commissionable().is_none());
    let w = World::new(CommissioningFlow::Standard);
    assert!(w.commissionable().is_some());
}
