//! A managed device checks the Vendor ID of the fabric asking for a
//! review of its restrictions (Core 9.10.8.1) from its own fabric table
//! and the ledger.

mod support;

#[path = "dcl_support/mod.rs"]
mod dcl;

use std::time::Duration;

use support::*;
use weft_cert::MatterCert;
use weft_cert::chain::ChainTime;
use weft_controller::commissioner::{Event, Target};
use weft_controller::dcl::vid::{VidFailure, own_candidate, verify_own_fabric};
use weft_controller::discovery::{Discriminator, Filter};

// After commissioning, the node's entry for the administrator's fabric
// is taken as is: its Vendor ID stands when the fabric's root is on the
// ledger under that Vendor ID, and not otherwise, nor under a Vendor ID
// the fabric merely claims.
// req: CORE-9.10.8.1-002
#[test]
fn the_reviewing_fabric_vendor_id_is_checked() {
    let mut w = World::new();
    let now = w.now;
    let p = w.c().params(ADMIN_VENDOR);
    let f = Filter {
        discriminator: Discriminator::Long(DISCRIMINATOR),
        vendor_product: Some((0xFFF1, 0x8000)),
    };
    assert!(w.c().commission(Target::Discover(f), PASSCODE, p, now));
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    let c = (*r).expect("commissioned");

    let core = w.node.core();
    let fabric = core.fabrics.get(c.fabric_index).expect("the fabric entry");
    let candidate = own_candidate(fabric);
    assert_eq!(candidate.vendor_id, ADMIN_VENDOR);
    let root = MatterCert::decode(&fabric.rcac).unwrap().to_x509();
    let on_ledger = dcl::noc_record(&root, ADMIN_VENDOR, 1);
    let time = ChainTime::Trusted(AT);
    let ok = verify_own_fabric(&candidate, std::slice::from_ref(&on_ledger), time).unwrap();
    assert_eq!(ok.vendor_id, ADMIN_VENDOR);
    assert!(ok.still_applies(&candidate));
    assert_eq!(
        verify_own_fabric(&candidate, &[], time).err(),
        Some(VidFailure::NoGlobalRoot)
    );
    let elsewhere = dcl::noc_record(&root, ADMIN_VENDOR + 1, 1);
    assert_eq!(
        verify_own_fabric(&candidate, &[elsewhere], time).err(),
        Some(VidFailure::NoGlobalRoot),
        "listed under another vendor"
    );
}
