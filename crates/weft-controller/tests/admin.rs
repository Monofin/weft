//! Administering a commissioned weft-node: commissioning windows for a
//! second administrator, whole-list ACL writes, Groupcast membership and
//! Vendor ID verification.

mod support;

use std::time::Duration;

use std::sync::Arc;
use support::*;
use weft_controller::admin::{
    AclEntry, AclError, AuthMode, EnhancedWindow, FabricEvidence, Privilege, TrustAnchor,
    VidFailure, fabric_evidence, join_group, membership, membership_path,
    open_basic_commissioning_window, sign_vid_verification, verify_vendor_id,
    vid_verification_reads, write_acl,
};
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{Commissioned, Reply, Request};
use weft_controller::discovery::{Discriminator, Filter};
use weft_controller::fields::{self, Attributes};
use weft_controller::ids::{access_control as ac, operational_credentials as oc};
use weft_im::{InvokeResponse, Status};
use weft_message::SessionHandle;

use weft_cert::MatterCert;
use weft_cert::cert::{Extension, key_identifier, key_usage};
use weft_cert::dn::{self, AttrValue, Attribute, Dn};
use weft_cert::vid::{FabricReference, Statement};
use weft_controller::fields::structure;
use weft_crypto::{Drbg, KeyPair};
use weft_im::engine::model::{Cluster, Endpoint};
use weft_im::model::cluster::{Classification, ClusterDef, ClusterInstance, InstanceConfig};
use weft_tlv::Value;

fn filter() -> Filter {
    Filter {
        discriminator: Discriminator::Long(DISCRIMINATOR),
        vendor_product: Some((0xFFF1, 0x8000)),
    }
}

fn commission(w: &mut World, i: usize, f: Filter, passcode: u32) -> Commissioned {
    let now = w.now;
    let p = w.admins[i].params(ADMIN_VENDOR + i as u16);
    assert!(w.admins[i].commission(Target::Discover(f), passcode, p, now));
    let Some(Event::Done(r)) = w.until(i, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    match *r {
        Ok(c) => c,
        Err(f) => panic!("failed: {f:?}"),
    }
}

fn connect(w: &mut World, i: usize, node: u64) -> SessionHandle {
    let now = w.now;
    w.admins[i].connect(node, now);
    match w.until(i, Duration::from_secs(30), |e| {
        matches!(e, Event::Connected { .. } | Event::ConnectFailed { .. })
    }) {
        Some(Event::Connected { session, .. }) => session,
        e => panic!("not connected: {e:?}"),
    }
}

fn request(w: &mut World, i: usize, s: SessionHandle, r: Request) -> Reply {
    let now = w.now;
    let id = w.admins[i].request(s, r, now).expect("sent");
    match w.until(
        i,
        Duration::from_secs(40),
        |e| matches!(e, Event::Reply(j, _) if *j == id),
    ) {
        Some(Event::Reply(_, r)) => r,
        e => panic!("no reply: {e:?}"),
    }
}

fn status_of(r: &Reply) -> Option<Status> {
    match r {
        Reply::Invoke(Some(InvokeResponse::Status(s))) => Some(s.status.status),
        Reply::Invoke(Some(InvokeResponse::Command(_))) => Some(Status::SUCCESS),
        Reply::Failed(s) => *s,
        _ => None,
    }
}

fn read(w: &mut World, i: usize, s: SessionHandle, r: Request) -> Attributes {
    match request(w, i, s, r) {
        Reply::Read(reports) => {
            let mut a = Attributes::default();
            a.extend(&reports);
            a
        }
        r => panic!("{r:?}"),
    }
}

// req: CORE-11.19.8.1-001, CORE-11.19.8.1-004, CORE-11.19.8.1-014, CORE-12.3-001, CORE-12.3-002, CORE-12.4-001
#[test]
fn a_second_administrator_joins_through_an_enhanced_window() {
    let mut w = World::new();
    let c = commission(&mut w, 0, filter(), PASSCODE);
    let s = connect(&mut w, 0, c.node_id);
    let win = EnhancedWindow::new(180, 2000, w.admins[0].drbg());
    assert_ne!(win.passcode.value(), PASSCODE);
    let r = request(&mut w, 0, s, win.request());
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    // The new administrator finds the node by the window's payload.
    w.add_admin(b"commissioner 2");
    let p = win.payload(0xFFF1, 0x8000);
    let c2 = commission(&mut w, 1, Filter::from_payload(&p), win.passcode.value());
    assert_ne!(c2.fabric_id, c.fabric_id);
    assert_eq!(w.node.core().fabrics.len(), 2);
}

// req: CORE-11.19.8.2-001, CORE-11.19.8.2-005
#[test]
fn a_second_administrator_joins_through_a_basic_window() {
    let mut w = World::new();
    let c = commission(&mut w, 0, filter(), PASSCODE);
    let s = connect(&mut w, 0, c.node_id);
    let r = request(&mut w, 0, s, open_basic_commissioning_window(180));
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    w.add_admin(b"commissioner 2");
    commission(&mut w, 1, filter(), PASSCODE);
    assert_eq!(w.node.core().fabrics.len(), 2);
}

// req: CORE-6.6.2.1.2-016, CORE-6.6.2.1.2-017, CORE-6.6.2.1.2-018
#[test]
fn acls_are_written_whole() {
    let mut w = World::new();
    let c = commission(&mut w, 0, filter(), PASSCODE);
    let admin = w.admins[0].node_id();
    let s = connect(&mut w, 0, c.node_id);
    let entries = vec![
        AclEntry {
            privilege: Privilege::Administer,
            auth_mode: AuthMode::Case,
            subjects: vec![admin],
            targets: vec![],
        },
        AclEntry {
            privilege: Privilege::Operate,
            auth_mode: AuthMode::Case,
            subjects: vec![0x1234, 0x5678],
            targets: vec![],
        },
    ];
    // A wildcard subject needs asking for; losing Administer is refused.
    let mut wild = entries.clone();
    wild[1].subjects.clear();
    assert_eq!(
        write_acl(&wild, admin, false),
        Err(AclError::WildcardSubject)
    );
    assert_eq!(
        write_acl(&entries[1..], admin, false),
        Err(AclError::NoAdministrator)
    );
    let r = request(&mut w, 0, s, write_acl(&entries, admin, false).unwrap());
    assert_eq!(r, Reply::Write(vec![Status::SUCCESS]));
    let a = read(
        &mut w,
        0,
        s,
        Request::Read(vec![weft_im::AttributePath::new(0, ac::ID, ac::attr::ACL)]),
    );
    let acl = fields::items(a.get(0, ac::ID, ac::attr::ACL).unwrap());
    assert_eq!(acl.len(), 2);
    let subjects: Vec<u64> = fields::items(fields::field(acl[1], 3).unwrap())
        .into_iter()
        .filter_map(fields::as_uint)
        .collect();
    assert_eq!(subjects, vec![0x1234, 0x5678]);
    // What was read back parses to what was written; the deprecated
    // Proxy View privilege (2) is not one this side represents.
    let parsed: Vec<AclEntry> = acl.iter().filter_map(|v| AclEntry::parse(v)).collect();
    assert_eq!(parsed, entries);
    let mut proxy = entries[1].value();
    if let weft_tlv::Value::Structure(m) = &mut proxy {
        for e in m.iter_mut() {
            if e.tag == weft_tlv::Tag::Context(1) {
                e.value = weft_tlv::Value::Unsigned(2);
            }
        }
    }
    assert_eq!(AclEntry::parse(&proxy), None);
}

fn evidence(w: &mut World, s: SessionHandle, index: u8) -> FabricEvidence {
    let a = read(w, 0, s, Request::ReadAll(vid_verification_reads()));
    fabric_evidence(
        a.get(0, oc::ID, oc::NOCS).unwrap(),
        a.get(0, oc::ID, oc::FABRICS).unwrap(),
        a.get(0, oc::ID, oc::TRUSTED_ROOT_CERTIFICATES).unwrap(),
        index,
    )
    .unwrap()
}

fn x509_of(matter_tlv: &[u8]) -> Vec<u8> {
    MatterCert::decode(matter_tlv).unwrap().to_x509()
}

/// Runs the procedure for the fabric of admin 0; `anchors` stand for the
/// ledger's Operational Trust Anchors of its Vendor ID.
fn vid_check(
    w: &mut World,
    s: SessionHandle,
    index: u8,
    anchors: &[TrustAnchor],
    tamper: impl Fn(&mut FabricEvidence),
) -> Result<(), VidFailure> {
    let mut ev = evidence(w, s, index);
    tamper(&mut ev);
    let (challenge, req) = sign_vid_verification(index, w.admins[0].drbg());
    let r = request(w, 0, s, req);
    let Reply::Invoke(Some(resp)) = r else {
        panic!("{r:?}")
    };
    let f = fields::response_fields(&resp).unwrap().clone();
    let att = w.admins[0].attestation_challenge(s).unwrap();
    verify_vendor_id(&ev, &challenge, &att, &f, anchors, AT)
}

// req: CORE-6.4.10-001, CORE-6.4.10.1-005
#[test]
fn a_fabric_vendor_id_is_verified_against_its_global_root() {
    let mut w = World::new();
    let c = commission(&mut w, 0, filter(), PASSCODE);
    let s = connect(&mut w, 0, c.node_id);
    let root = TrustAnchor {
        certificate: x509_of(&w.admins[0].authority().rcac()),
        is_root: true,
        is_vid_verification_signer: false,
    };
    let i = c.fabric_index;
    assert_eq!(
        vid_check(&mut w, s, i, std::slice::from_ref(&root), |_| {}),
        Ok(())
    );
    // No such root in the ledger: not deemed authentic.
    assert_eq!(
        vid_check(&mut w, s, i, &[], |_| {}),
        Err(VidFailure::NoGlobalRoot)
    );
    // A claimed Vendor ID other than the one the node signed for.
    assert_eq!(
        vid_check(&mut w, s, i, &[root], |e| e.vendor_id = 0xFFF3),
        Err(VidFailure::Signature)
    );
}

// req: CORE-6.4.10.1-001, CORE-6.4.10.1-002, CORE-6.4.10.2-001
#[test]
fn a_fabric_vendor_id_is_verified_through_a_statement() {
    let mut w = World::new();
    let c = commission(&mut w, 0, filter(), PASSCODE);
    let s = connect(&mut w, 0, c.node_id);
    let mut d = Drbg::new(b"vvs");
    let root_key = KeyPair::generate(&mut d);
    let signer_key = KeyPair::generate(&mut d);
    let rpk = root_key.public_key().to_uncompressed();
    let spk = signer_key.public_key().to_uncompressed();
    let root_dn = Dn(vec![Attribute {
        tag: dn::RCAC_ID,
        value: AttrValue::Id(0x77),
    }]);
    let mut root = MatterCert {
        serial: vec![1],
        issuer: root_dn.clone(),
        not_before: AT - 3600,
        not_after: 0,
        subject: root_dn.clone(),
        public_key: rpk,
        extensions: vec![
            Extension::BasicConstraints {
                is_ca: true,
                path_len: None,
            },
            Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
            Extension::SubjectKeyId(key_identifier(&rpk)),
            Extension::AuthorityKeyId(key_identifier(&rpk)),
        ],
        signature: [0; 64],
    };
    root.sign(&root_key, &mut d);
    let mut signer = MatterCert {
        serial: vec![2],
        issuer: root_dn,
        not_before: AT - 3600,
        not_after: 0,
        subject: Dn(vec![Attribute {
            tag: dn::ICAC_ID,
            value: AttrValue::Id(0x78),
        }]),
        public_key: spk,
        extensions: vec![
            Extension::BasicConstraints {
                is_ca: false,
                path_len: None,
            },
            Extension::KeyUsage(key_usage::DIGITAL_SIGNATURE),
            Extension::SubjectKeyId(key_identifier(&spk)),
            Extension::AuthorityKeyId(key_identifier(&rpk)),
        ],
        signature: [0; 64],
    };
    signer.sign(&root_key, &mut d);
    let vvsc = signer.to_x509();
    // The statement for this fabric, installed with its signer.
    let ev = evidence(&mut w, s, c.fabric_index);
    let st = Statement::sign(
        &signer_key,
        &key_identifier(&spk),
        &FabricReference {
            root_public_key: &ev.root_public_key,
            fabric_id: ev.fabric_id,
            vendor_id: ev.vendor_id,
        },
        &mut d,
    );
    let set = Request::Invoke {
        endpoint: 0,
        cluster: oc::ID,
        command: 0x0C,
        fields: structure(vec![(1, Value::Bytes(st.encode().to_vec()))]),
        response: None,
        timed: false,
        wait: true,
    };
    let r = request(&mut w, 0, s, set);
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    // The fabric has an ICAC, so the node holds no VVSC: the ledger's
    // signer entry is used.
    let anchor = TrustAnchor {
        certificate: root.to_x509(),
        is_root: true,
        is_vid_verification_signer: false,
    };
    let by_ledger = TrustAnchor {
        certificate: vvsc,
        is_root: false,
        is_vid_verification_signer: true,
    };
    let i = c.fabric_index;
    assert_eq!(
        vid_check(&mut w, s, i, &[anchor.clone(), by_ledger.clone()], |_| {}),
        Ok(())
    );
    assert_eq!(
        vid_check(&mut w, s, i, &[anchor], |_| {}),
        Err(VidFailure::NoSigner)
    );
    // Without a self-signed anchor that issued it, the signer has no path.
    assert_eq!(
        vid_check(&mut w, s, i, std::slice::from_ref(&by_ledger), |_| {}),
        Err(VidFailure::SignerPath)
    );
    let other = TrustAnchor {
        certificate: x509_of(&w.admins[0].authority().rcac()),
        is_root: true,
        is_vid_verification_signer: false,
    };
    assert_eq!(
        vid_check(&mut w, s, i, &[other, by_ledger], |_| {}),
        Err(VidFailure::SignerPath)
    );
    // Through intermediates: three certificates from signer to root are
    // allowed, four are not.
    let ca = |serial: u8,
              id: u64,
              issuer: &MatterCert,
              key: &KeyPair,
              public: [u8; 65],
              d: &mut Drbg| {
        let mut c = MatterCert {
            serial: vec![serial],
            issuer: issuer.subject.clone(),
            not_before: AT - 3600,
            not_after: 0,
            subject: Dn(vec![Attribute {
                tag: dn::ICAC_ID,
                value: AttrValue::Id(id),
            }]),
            public_key: public,
            extensions: vec![
                Extension::BasicConstraints {
                    is_ca: true,
                    path_len: None,
                },
                Extension::KeyUsage(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN),
                Extension::SubjectKeyId(key_identifier(&public)),
                Extension::AuthorityKeyId(key_identifier(&issuer.public_key)),
            ],
            signature: [0; 64],
        };
        c.sign(key, d);
        c
    };
    let k1 = KeyPair::generate(&mut d);
    let k2 = KeyPair::generate(&mut d);
    let p1 = k1.public_key().to_uncompressed();
    let p2 = k2.public_key().to_uncompressed();
    let int1 = ca(3, 0x79, &root, &root_key, p1, &mut d);
    let int2 = ca(4, 0x7A, &int1, &k1, p2, &mut d);
    let leaf = |serial: u8, issuer: &MatterCert, key: &KeyPair, d: &mut Drbg| {
        let mut c = signer.clone();
        c.serial = vec![serial];
        c.issuer = issuer.subject.clone();
        c.extensions[3] = Extension::AuthorityKeyId(key_identifier(&issuer.public_key));
        c.sign(key, d);
        TrustAnchor {
            certificate: c.to_x509(),
            is_root: false,
            is_vid_verification_signer: true,
        }
    };
    let inter = |c: &MatterCert| TrustAnchor {
        certificate: c.to_x509(),
        is_root: false,
        is_vid_verification_signer: false,
    };
    let root_anchor = TrustAnchor {
        certificate: root.to_x509(),
        is_root: true,
        is_vid_verification_signer: false,
    };
    let three = leaf(5, &int1, &k1, &mut d);
    assert_eq!(
        vid_check(
            &mut w,
            s,
            i,
            &[root_anchor.clone(), inter(&int1), three],
            |_| {}
        ),
        Ok(())
    );
    let four = leaf(6, &int2, &k2, &mut d);
    assert_eq!(
        vid_check(
            &mut w,
            s,
            i,
            &[root_anchor, inter(&int1), inter(&int2), four],
            |_| {}
        ),
        Err(VidFailure::SignerPath)
    );
}

// req: CORE-2.12.3-001
#[test]
fn group_membership_through_groupcast() {
    let mut w = World::new();
    let ep = expose_light(&mut w);
    let c = commission(&mut w, 0, filter(), PASSCODE);
    let s = connect(&mut w, 0, c.node_id);
    // A key set for the group first.
    let r = request(
        &mut w,
        0,
        s,
        join_group(0, 0x0101, &[ep], 0x01A1, Some([0x5A; 16])),
    );
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    let a = read(&mut w, 0, s, Request::Read(vec![membership_path(0)]));
    let m = membership(a.get(0, 0x0065, 0).unwrap());
    assert_eq!(m.len(), 1);
    assert_eq!((m[0].group_id, m[0].key_set_id), (0x0101, 0x01A1));
    assert_eq!(m[0].endpoints, vec![ep]);
    // Auxiliary ACL entries for the group, turned on and off.
    let r = request(
        &mut w,
        0,
        s,
        weft_controller::admin::configure_auxiliary_acl(0, 0x0101, true),
    );
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    let a = read(&mut w, 0, s, Request::Read(vec![membership_path(0)]));
    assert_eq!(
        membership(a.get(0, 0x0065, 0).unwrap())[0].has_auxiliary_acl,
        Some(true)
    );
    // Joining again with the optional fields: the auxiliary entries off
    // and the endpoint list replaced.
    let r = request(
        &mut w,
        0,
        s,
        weft_controller::admin::join_group_with(
            0,
            0x0101,
            &[ep],
            0x01A1,
            None,
            weft_controller::admin::JoinOptions {
                use_auxiliary_acl: Some(false),
                replace_endpoints: Some(true),
                mcast_addr_policy: None,
            },
        ),
    );
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    let a = read(&mut w, 0, s, Request::Read(vec![membership_path(0)]));
    let m = membership(a.get(0, 0x0065, 0).unwrap());
    assert_eq!(
        (m[0].endpoints.clone(), m[0].has_auxiliary_acl),
        (vec![ep], Some(false))
    );
    let r = request(
        &mut w,
        0,
        s,
        weft_controller::admin::leave_group(0, 0x0101, &[]),
    );
    assert_eq!(status_of(&r), Some(Status::SUCCESS), "{r:?}");
    let a = read(&mut w, 0, s, Request::Read(vec![membership_path(0)]));
    assert!(membership(a.get(0, 0x0065, 0).unwrap()).is_empty());
}

static IDENTIFY_DEF: ClusterDef = ClusterDef {
    id: 0x0003,
    name: "Identify",
    revision: 6,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &[],
    events: &[],
};

/// An endpoint with Identify and Groups, so that it can join a group.
fn expose_light(w: &mut World) -> u16 {
    let mut e = Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.insert(
        0x0003,
        Cluster {
            instance: ClusterInstance::new(&IDENTIFY_DEF, &InstanceConfig::default(), 0).unwrap(),
            server: None,
        },
    );
    e.clusters
        .insert(0x0004, w.node.groups_cluster(true, Arc::new(|| false)));
    let now = w.now;
    w.node.expose(b"light", e, now).unwrap()
}

// The node is the Trusted Time Source of a node commissioned later: its
// ACL gains View on Time Synchronization for that node, once.
// req: CORE-5.5-055
#[test]
fn the_time_source_lets_the_commissionee_read_it() {
    let mut w = World::new();
    let c = commission(&mut w, 0, filter(), PASSCODE);
    let s = connect(&mut w, 0, c.node_id);
    let path = weft_im::AttributePath::new(0, ac::ID, ac::attr::ACL);
    let acl_now = |w: &mut World| -> Vec<AclEntry> {
        let a = read(w, 0, s, Request::Read(vec![path]));
        fields::items(a.get(0, ac::ID, ac::attr::ACL).unwrap())
            .into_iter()
            .map(|v| AclEntry::parse(v).expect("parsed"))
            .collect()
    };
    let acl = acl_now(&mut w);
    let newcomer = 0x1234;
    let add = weft_controller::admin::time_source_view(&acl, newcomer, 0).expect("needed");
    let mut all = acl.clone();
    all.push(add);
    let admin = w.c().node_id();
    let r = request(&mut w, 0, s, write_acl(&all, admin, false).unwrap());
    assert!(
        matches!(r, Reply::Write(ref st) if st.iter().all(|x| *x == Status::SUCCESS)),
        "{r:?}"
    );
    let acl = acl_now(&mut w);
    assert_eq!(acl, all);
    assert!(
        acl.iter()
            .any(|e| e.grants(newcomer, Privilege::View, 0, 0x0038))
    );
    assert!(
        !acl.iter()
            .any(|e| e.grants(newcomer, Privilege::View, 0, 0x0028))
    );
    assert_eq!(
        weft_controller::admin::time_source_view(&acl, newcomer, 0),
        None
    );
}
