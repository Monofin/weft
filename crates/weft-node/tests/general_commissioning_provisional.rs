//! The provisional NetworkRecovery feature of General Commissioning
//! (5.9, 11.10.6.11, 11.10.6.12).
#![cfg(feature = "provisional")]

mod support;

use std::time::Instant;

use support::*;
use weft_node::clusters::general_commissioning::{self as gc, NetworkRecoveryReason};
use weft_tlv::Value;

fn list(v: Value) -> Vec<u64> {
    match v {
        Value::Array(a) => a
            .into_iter()
            .filter_map(|e| match e.value {
                Value::Unsigned(n) => Some(n),
                _ => None,
            })
            .collect(),
        _ => panic!("not a list"),
    }
}

fn identifier(fx: &mut Fx) -> Vec<u8> {
    match fx.read(&pase_peer(1, 0), gc::ID, gc::attr::RECOVERY_IDENTIFIER) {
        Ok(Value::Bytes(b)) => b,
        other => panic!("{other:?}"),
    }
}

// A node with the feature serves RecoveryIdentifier, eight random bytes
// kept across a restart and replaced at a factory reset, and
// NetworkRecoveryReason, null but while the flow runs; the FeatureMap
// has NR. Without the feature neither attribute is there.
// req: CORE-11.10.6.11-001, CORE-11.10.6.11-002, CORE-11.10.6.11-003, CORE-11.10.6.12-001, CORE-11.10.6.12-002, CORE-11.10.5.3-001
#[test]
fn recovery_identifier_and_reason() {
    let p = pase_peer(1, 0);
    let mut plain = Fx::new();
    let attrs = list(plain.read(&p, gc::ID, 0xFFFB).unwrap());
    assert!(!attrs.contains(&0x0A) && !attrs.contains(&0x0B));
    assert_eq!(plain.read(&p, gc::ID, 0xFFFC), Ok(Value::Unsigned(0)));

    let mut core = core_with(None, Instant::now());
    core.enable_network_recovery();
    let mut fx = Fx::from_core(core);
    let attrs = list(fx.read(&p, gc::ID, 0xFFFB).unwrap());
    assert!(attrs.contains(&0x0A) && attrs.contains(&0x0B));
    assert_eq!(
        fx.read(&p, gc::ID, 0xFFFC),
        Ok(Value::Unsigned(u64::from(gc::feature::NETWORK_RECOVERY)))
    );
    let id = identifier(&mut fx);
    assert_eq!(id.len(), 8);
    assert_eq!(
        fx.read(&p, gc::ID, gc::attr::NETWORK_RECOVERY_REASON),
        Ok(Value::Null)
    );
    fx.core()
        .set_network_recovery_reason(Some(NetworkRecoveryReason::Visibility));
    assert_eq!(
        fx.read(&p, gc::ID, gc::attr::NETWORK_RECOVERY_REASON),
        Ok(Value::Unsigned(2))
    );
    fx.core().set_network_recovery_reason(None);
    assert_eq!(
        fx.read(&p, gc::ID, gc::attr::NETWORK_RECOVERY_REASON),
        Ok(Value::Null)
    );
    // Two nodes draw their own.
    let mut other = core_with(None, Instant::now());
    other.enable_network_recovery();
    assert_ne!(other.network_recovery.unwrap().identifier.to_vec(), id);
    // Kept across a restart.
    let saved = fx.core().snapshot();
    let mut again = core_with(None, Instant::now());
    again.enable_network_recovery();
    again.restore(&saved).unwrap();
    assert_eq!(again.network_recovery.unwrap().identifier.to_vec(), id);
    // A factory reset draws a new one.
    fx.core().factory_reset();
    let after = identifier(&mut fx);
    assert_eq!(after.len(), 8);
    assert_ne!(after, id);
}
