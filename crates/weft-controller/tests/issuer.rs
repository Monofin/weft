//! Fabric and Node ID allocation, CASE Authenticated Tags and NOC
//! issuance.

mod support;

use support::*;
use weft_cert::MatterCert;
use weft_cert::dn::{self, AttrValue};
use weft_controller::issuer::{
    Authority, Cat, IssueError, MAX_OPERATIONAL_NODE_ID, MIN_OPERATIONAL_NODE_ID,
};
use weft_crypto::{Drbg, KeyPair};

fn authority(d: &mut Drbg) -> Authority {
    Authority::new(1, Some(2), validity(), d).unwrap()
}

// req: CORE-6.4.3-001
#[test]
fn fabric_ids_are_unique_under_a_root_and_never_zero() {
    let mut d = Drbg::new(b"f");
    let mut a = authority(&mut d);
    let f = a.new_fabric(Some(0x1234), &mut d).unwrap();
    assert_eq!(a.new_fabric(Some(f), &mut d), Err(IssueError::FabricId));
    assert_eq!(a.new_fabric(Some(0), &mut d), Err(IssueError::FabricId));
    let mut seen = vec![f];
    for _ in 0..50 {
        let g = a.new_fabric(None, &mut d).unwrap();
        assert!(g != 0 && !seen.contains(&g));
        seen.push(g);
    }
}

// req: CORE-6.4.3-002
#[test]
fn commissioning_joins_an_existing_fabric() {
    let mut d = Drbg::new(b"f");
    let mut a = authority(&mut d);
    let f = a.fabric_for_commissioning(None, &mut d);
    assert_eq!(a.fabric_for_commissioning(None, &mut d), f);
    let g = a.new_fabric(None, &mut d).unwrap();
    assert_eq!(a.fabric_for_commissioning(Some(g), &mut d), g);
    assert_eq!(a.fabric_for_commissioning(None, &mut d), f);
    assert_eq!(a.fabrics().len(), 2);
}

// req: CORE-6.4.3-003
#[test]
fn node_ids_are_unique_and_operational() {
    let mut d = Drbg::new(b"n");
    let mut a = authority(&mut d);
    let f = a.new_fabric(None, &mut d).unwrap();
    let n = a.allocate_node_id(f, Some(5), &mut d).unwrap();
    assert_eq!(
        a.allocate_node_id(f, Some(n), &mut d),
        Err(IssueError::NodeId)
    );
    assert_eq!(
        a.allocate_node_id(f, Some(0), &mut d),
        Err(IssueError::NodeId)
    );
    assert_eq!(
        a.allocate_node_id(f, Some(MAX_OPERATIONAL_NODE_ID + 1), &mut d),
        Err(IssueError::NodeId)
    );
    for _ in 0..100 {
        let m = a.allocate_node_id(f, None, &mut d).unwrap();
        assert!((MIN_OPERATIONAL_NODE_ID..=MAX_OPERATIONAL_NODE_ID).contains(&m));
    }
    assert_eq!(a.fabric(f).unwrap().allocated.len(), 101);
    a.release_node_id(f, n);
    assert_eq!(a.allocate_node_id(f, Some(n), &mut d), Ok(n));
}

// req: CORE-6.6.2.1.2-011, CORE-6.6.2.1.2-001
#[test]
fn cat_versions() {
    assert_eq!(Cat::new(0x10, 0), None);
    let c = Cat::new(0x10, 1).unwrap();
    assert_eq!(c.subject(), 0xFFFF_FFFD_0010_0001);
    assert_eq!(c.next_version(), Cat::new(0x10, 2));
    assert_eq!(Cat::new(0x10, 0xFFFF).unwrap().next_version(), None);
    assert!(c.generally_available());
    assert!(!Cat::new(0xF000, 1).unwrap().generally_available());
}

// req: CORE-6.4.11-004
#[test]
fn a_noc_holds_only_ids_and_chains_to_the_root() {
    let mut d = Drbg::new(b"noc");
    let mut a = authority(&mut d);
    let f = a.new_fabric(None, &mut d).unwrap();
    let n = a.allocate_node_id(f, None, &mut d).unwrap();
    let k = KeyPair::generate(&mut d).public_key().to_uncompressed();
    let cats = [Cat::new(1, 1).unwrap(), Cat::new(2, 3).unwrap()];
    let chain = a.issue_noc(f, n, &k, &cats, &mut d).unwrap();
    let c = MatterCert::decode(&chain.noc).unwrap();
    let tags: Vec<u8> = c.subject.0.iter().map(|a| a.tag).collect();
    assert_eq!(
        tags,
        vec![dn::NODE_ID, dn::FABRIC_ID, dn::NOC_CAT, dn::NOC_CAT]
    );
    assert_eq!(c.subject.0[0].value, AttrValue::Id(n));
    weft_cert::verify_noc_chain(&chain.noc, chain.icac.as_deref(), &chain.rcac, AT).unwrap();
    // Bad CATs and unallocated IDs are refused.
    let dup = [Cat::new(1, 1).unwrap(), Cat::new(1, 2).unwrap()];
    assert_eq!(a.issue_noc(f, n, &k, &dup, &mut d), Err(IssueError::Cats));
    assert_eq!(
        a.issue_noc(f, n, &k, &[Cat(0x0001_0000)], &mut d),
        Err(IssueError::Cats)
    );
    assert_eq!(
        a.issue_noc(f, n + 1, &k, &[], &mut d),
        Err(IssueError::NodeId)
    );
}
