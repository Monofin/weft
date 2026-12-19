//! The Joint Fabric Administrator cluster (Core 11.25) and the node's part
//! in the Joint Commissioning Method (Core 12.2.5): the node is Ecosystem
//! B's administrator, commissioned on its own fabric by admin B, and joins
//! the Joint Fabric that admin A anchors.

mod support;

use support::wire::*;
use support::*;
use weft_cert::MatterCert;
use weft_cert::cert::{Extension, key_identifier};
use weft_cert::dn::{self, AttrValue};
use weft_crypto::{Drbg, KeyPair};
use weft_dnssd::matter::CommissioningMode;
use weft_im::engine::model::{Cluster, Endpoint};
use weft_im::model::cluster::{ClusterDef, ClusterInstance, InstanceConfig};
use weft_im::*;
use weft_message::SessionHandle;
use weft_node::clusters::joint_fabric_administrator::{self as jfa, attr, cmd};
use weft_node::clusters::operational_credentials as oc;
use weft_node::joint_fabric::{
    self as jf, AnchorCa, JointFabricEvent, KeySigner, Role, Validity, cat,
};
use weft_node::runtime::{Config as NodeConfig, JointFabricError, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_session::fabric::{EpochKey, OperationalCredentials};
use weft_tlv::Value;

/// The Anchor Fabric's Fabric ID.
const ANCHOR_FABRIC: u64 = 0x0000_0000_0000_A0A0;
/// The node's Node ID on the Joint Fabric.
const NODE_A: u64 = 0x0000_0000_0000_0A01;
/// Admin A's Node ID.
const ADMIN_A: u64 = 0x0000_0000_0000_0A02;
/// The passcode of the Joint Commissioning window.
const JCM_PASSCODE: u32 = 34_567_890;

const VALIDITY: Validity = Validity {
    not_before: 600_000_000,
    not_after: 0,
};

static DATASTORE_DEF: ClusterDef = ClusterDef {
    id: 0x0752,
    name: "JointFabricDatastore",
    revision: 1,
    classification: weft_im::model::cluster::Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &[],
    events: &[],
};

/// A stand-in for the Joint Fabric Datastore cluster the device type
/// needs, which another part of Weft serves.
fn datastore() -> Cluster {
    Cluster {
        instance: ClusterInstance::new(&DATASTORE_DEF, &InstanceConfig::default(), 0).unwrap(),
        server: None,
    }
}

/// The anchor: a root of its own, an Anchor ICAC, and admin A's NOC.
struct Anchor {
    rcac: Vec<u8>,
    root_key: KeyPair,
    icac: Vec<u8>,
    ica_key: KeyPair,
}

impl Anchor {
    fn new(d: &mut Drbg) -> Self {
        let root_key = KeyPair::generate(d);
        let mut c = MatterCert::decode(&rcac()).unwrap();
        c.public_key = root_key.public_key().to_uncompressed();
        c.subject.0.retain(|a| a.tag != dn::FABRIC_ID);
        c.subject.0.push(dn::Attribute {
            tag: dn::FABRIC_ID,
            value: AttrValue::Id(ANCHOR_FABRIC),
        });
        c.issuer = c.subject.clone();
        let id = key_identifier(&c.public_key);
        for e in c.extensions.iter_mut() {
            match e {
                Extension::SubjectKeyId(k) | Extension::AuthorityKeyId(k) => *k = id,
                _ => {}
            }
        }
        c.sign(&root_key, d);
        let rcac = c.encode();
        MatterCert::decode(&rcac).unwrap();
        let ica_key = KeyPair::generate(d);
        let icac = jf::issue_anchor_icac(
            &AnchorCa {
                rcac: &rcac,
                key: &root_key,
                fabric_id: ANCHOR_FABRIC,
            },
            &ica_key.public_key().to_uncompressed(),
            1,
            VALIDITY,
            d,
        )
        .unwrap();
        Self {
            rcac,
            root_key,
            icac,
            ica_key,
        }
    }

    fn ca(&self) -> AnchorCa<'_> {
        AnchorCa {
            rcac: &self.rcac,
            key: &self.root_key,
            fabric_id: ANCHOR_FABRIC,
        }
    }

    fn noc(&self, key: &[u8; 65], node: u64, cats: &[u32], d: &mut Drbg) -> Vec<u8> {
        jf::issue_noc(&self.icac, &self.ica_key, key, node, cats, VALIDITY, d).unwrap()
    }
}

fn admin_cat() -> u32 {
    cat(jf::ADMINISTRATOR_CAT_ID, 1)
}

fn anchor_cat() -> u32 {
    cat(jf::ANCHOR_CAT_ID, 1)
}

fn config() -> NodeConfig {
    let mut c = NodeConfig::new("eth0");
    c.joint_fabric = Some(jf::Config::default());
    c
}

struct T {
    w: World,
    /// Admin B and its CASE session on Fabric B.
    b: usize,
    cb: SessionHandle,
    /// Fabric B's index on the node.
    fb: u8,
    /// Admin A.
    a: usize,
    anchor: Anchor,
    /// The Joint Fabric Administrator endpoint.
    n: u16,
}

fn jfa_endpoint(w: &World) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![(jf::DEVICE_TYPE, 1)],
        ..Default::default()
    };
    e.clusters
        .insert(jfa::ID, w.node.joint_fabric_administrator().unwrap());
    e.clusters.insert(0x0752, datastore());
    e
}

/// The node on Fabric B, with its JFA endpoint, its ICA key, and
/// AdministratorFabricIndex naming Fabric B.
fn setup_with(role: Role) -> T {
    let mut cfg = config();
    cfg.joint_fabric = Some(jf::Config { role });
    let mut w = World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let b = w.admin();
    let (fb, cb) = w.commission(b, NODE);
    let now = w.now;
    let e = jfa_endpoint(&w);
    let n = w.node.expose(b"jfa", e, now).unwrap();
    // The node's ICA on Fabric B is the example ICAC.
    w.node
        .set_joint_fabric_signer(Box::new(KeySigner::new(vector_key("icac"))))
        .unwrap();
    w.node
        .set_administrator_fabric_index(Some(fb), now)
        .unwrap();
    let a = w.admin();
    let mut d = std::mem::replace(&mut w.drbg, drbg());
    let anchor = Anchor::new(&mut d);
    w.drbg = d;
    T {
        w,
        b,
        cb,
        fb,
        a,
        anchor,
        n,
    }
}

fn setup() -> T {
    setup_with(Role::Available)
}

impl T {
    fn invoke(
        &mut self,
        who: usize,
        s: SessionHandle,
        c: u32,
        f: Value,
        r: Option<u32>,
    ) -> InvokeResponse {
        self.w.invoke_at(who, s, self.n, jfa::ID, c, f, r).unwrap()
    }

    fn open_joint_window(&mut self) -> StatusIB {
        let r = self.invoke(
            self.b,
            self.cb,
            cmd::OPEN_JOINT_COMMISSIONING_WINDOW,
            ocw_fields(180, JCM_PASSCODE, 0x0ABC),
            None,
        );
        status(&r)
    }

    /// Admin A over PASE through the window: fail-safe, VID
    /// verification of Fabric B, CSR and root; the CSR's key.
    fn pase_to_csr(&mut self, vid: bool) -> (SessionHandle, [u8; 65]) {
        let a = self.a;
        let p = self.w.pase(a, JCM_PASSCODE).expect("PASE");
        let r = self
            .w
            .invoke(
                a,
                p,
                gc_id(),
                0x00,
                fields(&[(0, u(120)), (1, u(1))]),
                Some(0x01),
            )
            .unwrap();
        assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
        if vid {
            let r = self
                .w
                .invoke(
                    a,
                    p,
                    oc::ID,
                    oc::cmd::SIGN_VID_VERIFICATION_REQUEST,
                    fields(&[(0, u(self.fb.into())), (1, b(&[5; 32]))]),
                    Some(oc::cmd::SIGN_VID_VERIFICATION_RESPONSE),
                )
                .unwrap();
            assert!(response(&r).is_ok());
        }
        let r = self
            .w
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::CSR_REQUEST,
                fields(&[(0, b(&[9; 32]))]),
                Some(oc::cmd::CSR_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        let Some(Value::Bytes(el)) = field(&f, 0) else {
            panic!("NOCSRElements")
        };
        let key = csr_key(el);
        let r = self
            .w
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::ADD_TRUSTED_ROOT_CERTIFICATE,
                fields(&[(0, b(&self.anchor.rcac))]),
                None,
            )
            .unwrap();
        assert_eq!(status(&r), StatusIB::SUCCESS);
        (p, key)
    }

    /// AddNOC over `p`: the NOCResponse StatusCode and FabricIndex.
    fn add_noc(&mut self, p: SessionHandle, noc: &[u8], subject: u64) -> (u64, Option<u8>) {
        let a = self.a;
        let icac = self.anchor.icac.clone();
        let r = self
            .w
            .invoke(
                a,
                p,
                oc::ID,
                oc::cmd::ADD_NOC,
                fields(&[
                    (0, b(noc)),
                    (1, b(&icac)),
                    (2, b(&IPK)),
                    (3, u(subject)),
                    (4, u(0xFFF2)),
                ]),
                Some(oc::cmd::NOC_RESPONSE),
            )
            .unwrap();
        let (_, f) = response(&r).unwrap();
        let Some(Value::Unsigned(s)) = field(&f, 0) else {
            panic!("StatusCode")
        };
        let fi = match field(&f, 1) {
            Some(Value::Unsigned(i)) => Some(*i as u8),
            _ => None,
        };
        (*s, fi)
    }

    /// Admin A's credentials on the Joint Fabric, with the Anchor and
    /// Administrator CATs, and CASE to the node there.
    fn case_a(&mut self, cats: &[u32]) -> SessionHandle {
        let mut d = std::mem::replace(&mut self.w.drbg, drbg());
        let key = KeyPair::generate(&mut d);
        let noc = self
            .anchor
            .noc(&key.public_key().to_uncompressed(), ADMIN_A, cats, &mut d);
        self.w.drbg = d;
        let c = OperationalCredentials::new(
            1,
            self.anchor.rcac.clone(),
            Some(self.anchor.icac.clone()),
            noc,
            key,
            &[EpochKey {
                start_time: 0,
                key: IPK,
            }],
        )
        .unwrap();
        self.w.admins[self.a].sm.set_fabrics(vec![c]);
        self.w.case(self.a, NODE_A).expect("CASE")
    }

    /// The Joint Commissioning Method through AddNOC: Fabric A's index
    /// and admin A's CASE session.
    fn jcm_to_case(&mut self) -> (u8, SessionHandle) {
        assert_eq!(self.open_joint_window(), StatusIB::SUCCESS);
        let (p, key) = self.pase_to_csr(true);
        let mut d = std::mem::replace(&mut self.w.drbg, drbg());
        let noc = self.anchor.noc(&key, NODE_A, &[admin_cat()], &mut d);
        self.w.drbg = d;
        let (s, fa) = self.add_noc(p, &noc, jf::anchor_subject(1));
        assert_eq!(s, 0, "AddNOC");
        let c = self.case_a(&[anchor_cat(), admin_cat()]);
        (fa.unwrap(), c)
    }

    fn csr_request(&mut self, s: SessionHandle) -> InvokeResponse {
        self.invoke(
            self.a,
            s,
            cmd::ICAC_CSR_REQUEST,
            fields(&[]),
            Some(cmd::ICAC_CSR_RESPONSE),
        )
    }

    fn add_icac(&mut self, s: SessionHandle, icac: &[u8]) -> InvokeResponse {
        self.invoke(
            self.a,
            s,
            cmd::ADD_ICAC,
            fields(&[(0, b(icac))]),
            Some(cmd::ICAC_RESPONSE),
        )
    }

    fn cross_sign(&mut self, csr: &[u8]) -> Vec<u8> {
        let trusted = jf::trusted_icac_key(&icac()).unwrap();
        let mut d = std::mem::replace(&mut self.w.drbg, drbg());
        let x = jf::cross_sign_icac(&self.anchor.ca(), csr, &trusted, 7, VALIDITY, &mut d).unwrap();
        self.w.drbg = d;
        x
    }

    fn admin_fabric(&mut self, who: usize, s: SessionHandle) -> Value {
        self.w
            .read_at(who, s, self.n, jfa::ID, attr::ADMINISTRATOR_FABRIC_INDEX)
            .unwrap()
    }
}

fn gc_id() -> u32 {
    weft_node::clusters::general_commissioning::ID
}

fn csr_of(r: &InvokeResponse) -> (u64, Option<Vec<u8>>) {
    let (c, f) = response(r).unwrap();
    assert_eq!(c, cmd::ICAC_CSR_RESPONSE);
    let Some(Value::Unsigned(s)) = field(&f, 0) else {
        panic!("StatusCode")
    };
    let csr = match field(&f, 1) {
        Some(Value::Bytes(b)) => Some(b.clone()),
        _ => None,
    };
    (*s, csr)
}

fn icac_status(r: &InvokeResponse) -> u64 {
    let (c, f) = response(r).unwrap();
    assert_eq!(c, cmd::ICAC_RESPONSE);
    match field(&f, 0) {
        Some(Value::Unsigned(s)) => *s,
        _ => panic!("StatusCode"),
    }
}

/// The whole Joint Commissioning Method on the joining administrator's
/// side, from its own window to CommissioningComplete.
// req: CORE-11.25.1-001, CORE-11.25.5.1-001, CORE-11.25.6.1-001, CORE-11.25.6.2-001, CORE-11.25.6.2-002, CORE-11.25.6.3-001, CORE-11.25.6.3-002, CORE-11.25.6.3-003, CORE-11.25.6.3-004, CORE-11.25.6.3-016, CORE-11.25.6.4-001, CORE-11.25.6.4-002, CORE-11.25.6.9-001, CORE-11.25.6.9-002, CORE-12.2.5-001, CORE-12.2.5-004, CORE-12.2.5-005, CORE-12.2.5-019, CORE-12.2.5-023, CORE-12.2.5-027, CORE-12.2.5-028, CORE-12.2.5-029, CORE-12.2.5-033, CORE-12.2.5-035, CORE-12.2.5-036, CORE-12.2.5-037, CORE-12.2.5.4-001, CORE-12.2.5.4-002, CORE-12.2.5.4-004, CORE-12.2.5.4-005, CORE-12.2.5.4-006, CORE-12.2.5.4-007, CORE-12.2.5.4-008, CORE-12.2.5.4-014, CORE-12.2.4.2-001, CORE-12.2.4.2-002, CORE-4.3.1.13-004, CORE-12.2.5-038, CORE-12.1-001
#[test]
fn joint_commissioning_method() {
    let mut t = setup();
    let (cb, fb) = (t.cb, t.fb);
    let b = t.b;
    assert_eq!(t.admin_fabric(b, cb), u(fb.into()));
    // Before joining, the node is only available (JF=1).
    assert_eq!(t.w.node.joint_fabric_txt(), Some(1));

    // Step 1.a: admin B opens the window; it advertises CM=3.
    assert_eq!(t.open_joint_window(), StatusIB::SUCCESS);
    let (_, txt) = t.w.commissionable().expect("advertised");
    assert_eq!(txt.mode, CommissioningMode::JointFabric);
    assert_eq!(txt.joint_fabric, Some(1));
    assert_eq!(txt.discriminator, Some(0x0ABC));

    // Steps 3 to 5: commissioning up to AddNOC, with the VID verification
    // of Fabric B, a NOC with the Administrator CAT and the Anchor CAT as
    // CaseAdminSubject.
    let (p, key) = t.pase_to_csr(true);
    let mut d = std::mem::replace(&mut t.w.drbg, drbg());
    let noc = t.anchor.noc(&key, NODE_A, &[admin_cat()], &mut d);
    t.w.drbg = d;
    let (s, fa) = t.add_noc(p, &noc, jf::anchor_subject(1));
    assert_eq!(s, 0);
    let fa = fa.unwrap();
    // Admin A reaches the node over CASE on the Joint Fabric: the Anchor
    // CAT grants it Administer.
    let ca = t.case_a(&[anchor_cat(), admin_cat()]);

    // Step 6.a: the announcement, kept as JointEndPointA.
    let n = t.n;
    let r = t.invoke(
        t.a,
        ca,
        cmd::ANNOUNCE_JOINT_FABRIC_ADMINISTRATOR,
        fields(&[(0, u(n.into()))]),
        None,
    );
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(
        t.w.node.take_joint_fabric_events(),
        vec![JointFabricEvent::Announced {
            fabric: fa,
            node: ADMIN_A,
            endpoint: n
        }]
    );

    // Step 7: the ICA CSR, for the key of the node's ICAC on Fabric B and
    // signed with it.
    let r = t.csr_request(ca);
    let (s, csr) = csr_of(&r);
    assert_eq!(s, 0);
    let csr = csr.expect("ICACCSR");
    assert!(csr.len() <= 600);
    let trusted = jf::trusted_icac_key(&icac()).unwrap();
    assert_eq!(weft_cert::csr::verify(&csr).unwrap(), trusted);
    let x = t.cross_sign(&csr);
    let r = t.add_icac(ca, &x);
    assert_eq!(icac_status(&r), 0);
    // Step 9: AdministratorFabricIndex names Fabric A now.
    assert_eq!(t.admin_fabric(t.a, ca), u(fa.into()));

    // Step 10.
    assert_eq!(t.w.complete(t.a, ca), 0);
    assert_eq!(
        t.w.node.take_joint_fabric_events(),
        vec![JointFabricEvent::Joined {
            fabric: fa,
            vendor_id: 0xFFF2
        }]
    );
    let held = t.w.node.joint_fabric_icac().unwrap();
    assert_eq!(held.fabric, fa);
    assert_eq!(held.icac, x);
    assert_eq!(t.w.node.administrator_fabric_index(), Some(fa));
    assert_eq!(t.w.node.joint_fabric_vendor(), Some(0xFFF2));
    // Available is unset once on the Joint Fabric: an administrator now.
    assert_eq!(t.w.node.joint_fabric_txt(), Some(2));
    // The cross-signed ICAC carries the node's ICA key and chains to the
    // anchor's root, naming the Anchor Fabric.
    let xc = MatterCert::decode(&x).unwrap();
    assert_eq!(xc.public_key, trusted);
    assert_eq!(xc.subject.fabric_id(), Some(ANCHOR_FABRIC));
    weft_cert::chain::verify_icac_chain_at(&x, &t.anchor.rcac, weft_cert::ChainTime::Trusted(AT))
        .unwrap();
}

/// What ICACCSRRequest refuses, in the order 11.25.6.1 gives.
// req: CORE-11.25.6.1-002, CORE-11.25.6.1-003, CORE-11.25.6.1-004, CORE-11.25.6.1-005, CORE-11.25.6.3-005, CORE-11.25.6.3-006, CORE-12.2.5.3-001
#[test]
fn icac_csr_request_refusals() {
    let mut t = setup();
    // No fail-safe: FAILSAFE_REQUIRED, from admin B over CASE.
    let (b, cb) = (t.b, t.cb);
    let n = t.n;
    let r =
        t.w.invoke_at(
            b,
            cb,
            n,
            jfa::ID,
            cmd::ICAC_CSR_REQUEST,
            fields(&[]),
            Some(cmd::ICAC_CSR_RESPONSE),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::new(Status::FAILSAFE_REQUIRED));
    let r =
        t.w.invoke_at(
            b,
            cb,
            n,
            jfa::ID,
            cmd::ADD_ICAC,
            fields(&[(0, b_(&icac()))]),
            Some(cmd::ICAC_RESPONSE),
        )
        .unwrap();
    assert_eq!(status(&r), StatusIB::new(Status::FAILSAFE_REQUIRED));

    // Over PASE: INVALID_COMMAND, for both.
    assert_eq!(t.open_joint_window(), StatusIB::SUCCESS);
    let (p, key) = t.pase_to_csr(false);
    assert_eq!(
        status(&t.csr_request(p)),
        StatusIB::new(Status::INVALID_COMMAND)
    );
    assert_eq!(
        status(&t.add_icac(p, &icac())),
        StatusIB::new(Status::INVALID_COMMAND)
    );

    // Without the VID verification of Fabric B: VIDNotVerified.
    let mut d = std::mem::replace(&mut t.w.drbg, drbg());
    let noc = t.anchor.noc(&key, NODE_A, &[admin_cat()], &mut d);
    t.w.drbg = d;
    let (s, _) = t.add_noc(p, &noc, jf::anchor_subject(1));
    assert_eq!(s, 0);
    let ca = t.case_a(&[anchor_cat(), admin_cat()]);
    assert_eq!(csr_of(&t.csr_request(ca)), (4, None));

    // With AdministratorFabricIndex null: InvalidAdministratorFabricIndex.
    let now = t.w.now;
    t.w.node.set_administrator_fabric_index(None, now).unwrap();
    assert_eq!(csr_of(&t.csr_request(ca)), (5, None));
}

/// The VID verification counts within its fail-safe, and AddICAC once
/// per fail-safe; then neither command may run again.
// req: CORE-11.25.6.1-006, CORE-11.25.6.3-007
#[test]
fn once_per_fail_safe() {
    let mut t = setup();
    let (_, ca) = t.jcm_to_case();
    let (s, csr) = csr_of(&t.csr_request(ca));
    assert_eq!(s, 0);
    let x = t.cross_sign(&csr.unwrap());
    assert_eq!(icac_status(&t.add_icac(ca, &x)), 0);
    assert_eq!(
        status(&t.csr_request(ca)),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        status(&t.add_icac(ca, &x)),
        StatusIB::new(Status::CONSTRAINT_ERROR)
    );
}

/// AddICAC's three checks and their statuses.
// req: CORE-11.25.6.3-008, CORE-11.25.6.3-009, CORE-11.25.6.3-010, CORE-11.25.6.3-011, CORE-11.25.6.3-012, CORE-11.25.6.3-013, CORE-11.25.6.3-014, CORE-11.25.6.3-015, CORE-12.2.5.4-012, CORE-12.2.5.4-013
#[test]
fn add_icac_checks() {
    let mut t = setup();
    let (_, ca) = t.jcm_to_case();
    // No CSR given to this administrator yet: the key cannot match.
    let mut d = std::mem::replace(&mut t.w.drbg, drbg());
    let other = KeyPair::generate(&mut d);
    let wrong_key = jf::issue_anchor_icac(
        &t.anchor.ca(),
        &other.public_key().to_uncompressed(),
        9,
        VALIDITY,
        &mut d,
    )
    .unwrap();
    t.w.drbg = d;
    assert_eq!(icac_status(&t.add_icac(ca, &wrong_key)), 1);

    let (s, csr) = csr_of(&t.csr_request(ca));
    assert_eq!(s, 0);
    let csr = csr.unwrap();
    // 1: an ICAC from another root fails the chain.
    let mut d = std::mem::replace(&mut t.w.drbg, drbg());
    let stranger = Anchor::new(&mut d);
    t.w.drbg = d;
    let trusted = jf::trusted_icac_key(&icac()).unwrap();
    let mut d = std::mem::replace(&mut t.w.drbg, drbg());
    let foreign = jf::cross_sign_icac(&stranger.ca(), &csr, &trusted, 7, VALIDITY, &mut d).unwrap();
    t.w.drbg = d;
    assert_eq!(icac_status(&t.add_icac(ca, &foreign)), 2);
    // Not a certificate at all.
    assert_eq!(icac_status(&t.add_icac(ca, &[1, 2, 3])), 2);
    // 2: a well-chained ICAC for another key.
    assert_eq!(icac_status(&t.add_icac(ca, &wrong_key)), 1);
    // 3: the subject must name the Anchor Fabric.
    let mut c = MatterCert::decode(&t.cross_sign(&csr)).unwrap();
    for a in c.subject.0.iter_mut() {
        if a.tag == dn::FABRIC_ID {
            a.value = AttrValue::Id(0x1234);
        }
    }
    let mut d = std::mem::replace(&mut t.w.drbg, drbg());
    c.sign(&t.anchor.root_key, &mut d);
    t.w.drbg = d;
    assert_eq!(icac_status(&t.add_icac(ca, &c.encode())), 2);
    // Nothing of these was kept.
    assert_eq!(t.w.node.administrator_fabric_index(), Some(t.fb));
    let x = t.cross_sign(&csr);
    assert_eq!(icac_status(&t.add_icac(ca, &x)), 0);
}

/// AddNOC through a Joint Commissioning window takes only a NOC with the
/// Administrator CAT and the Anchor CAT as CaseAdminSubject.
// req: CORE-12.2.5-021, CORE-12.2.5-025, CORE-12.2.4.1-003
#[test]
fn add_noc_in_jcm() {
    let mut t = setup();
    assert_eq!(t.open_joint_window(), StatusIB::SUCCESS);
    let (p, key) = t.pase_to_csr(true);
    let mut d = std::mem::replace(&mut t.w.drbg, drbg());
    let plain = t.anchor.noc(&key, NODE_A, &[], &mut d);
    let good = t.anchor.noc(&key, NODE_A, &[admin_cat()], &mut d);
    t.w.drbg = d;
    // InvalidNOC without the Administrator CAT.
    assert_eq!(t.add_noc(p, &plain, jf::anchor_subject(1)), (3, None));
    // InvalidAdminSubject unless an Anchor CAT is the subject.
    assert_eq!(t.add_noc(p, &good, ADMIN), (6, None));
    assert_eq!(t.add_noc(p, &good, jf::administrator_subject(1)), (6, None));
    let (s, f) = t.add_noc(p, &good, jf::anchor_subject(1));
    assert_eq!(s, 0);
    assert!(f.is_some());
}

/// OpenJointCommissioningWindow and its statuses.
// req: CORE-11.25.6.5-001, CORE-11.25.5.1-002
#[test]
fn open_joint_window_statuses() {
    let mut t = setup();
    let (b, cb) = (t.b, t.cb);
    let now = t.w.now;
    t.w.node.set_administrator_fabric_index(None, now).unwrap();
    assert_eq!(t.admin_fabric(b, cb), Value::Null);
    assert_eq!(t.open_joint_window(), StatusIB::cluster(5));
    let fb = t.fb;
    t.w.node
        .set_administrator_fabric_index(Some(fb), now)
        .unwrap();
    // A bad verifier: PAKEParameterError.
    let mut f = ocw_fields(180, JCM_PASSCODE, 0x0ABC);
    if let Value::Structure(m) = &mut f {
        m[1].value = b_(&[1; 10]);
    }
    let r = t.invoke(b, cb, cmd::OPEN_JOINT_COMMISSIONING_WINDOW, f, None);
    assert_eq!(status(&r), StatusIB::cluster(2));
    // A timeout out of range.
    let r = t.invoke(
        b,
        cb,
        cmd::OPEN_JOINT_COMMISSIONING_WINDOW,
        ocw_fields(10, JCM_PASSCODE, 0x0ABC),
        None,
    );
    assert_eq!(status(&r), StatusIB::new(Status::INVALID_COMMAND));
    assert_eq!(t.open_joint_window(), StatusIB::SUCCESS);
    // Busy while open.
    assert_eq!(t.open_joint_window(), StatusIB::cluster(1));
    // The Administrator Commissioning cluster sees it as an enhanced
    // window opened from Fabric B.
    let ws = t.w.read(b, cb, 0x003C, 0).unwrap();
    assert_eq!(ws, u(1));
    assert_eq!(t.w.read(b, cb, 0x003C, 1).unwrap(), u(fb.into()));
}

/// The node opens a Joint Commissioning window itself, with a new random
/// passcode presented as an 11-digit code.
// req: CORE-12.2.5-006, CORE-12.2.5-007, CORE-12.2.5.2-001
#[test]
fn window_by_the_node() {
    let mut t = setup();
    let now = t.w.now;
    let win = t.w.node.open_joint_commissioning_window(300, now).unwrap();
    assert_ne!(win.passcode, PASSCODE);
    assert_eq!(win.manual_code.len(), 11);
    let m = weft_onboarding::ManualCode::parse(&win.manual_code).unwrap();
    assert_eq!(m.passcode.value(), win.passcode);
    assert_eq!(m.vendor_product, None);
    // The QR code carries the node's own Vendor and Product IDs, standard
    // flow and on-network discovery only.
    let q = weft_onboarding::parse_qr(&win.qr_code).unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].passcode.value(), win.passcode);
    assert_eq!(q[0].discriminator.value(), win.discriminator);
    assert_eq!(q[0].flow, CommissioningFlow::Standard);
    assert_eq!(q[0].capabilities, weft_onboarding::Capabilities::ON_NETWORK);
    let info = t.w.read(t.b, t.cb, 0x0028, 0x0002).unwrap();
    assert_eq!(u(q[0].vendor_id.into()), info);
    let (_, txt) = t.w.commissionable().unwrap();
    assert_eq!(txt.mode, CommissioningMode::JointFabric);
    assert_eq!(txt.discriminator, Some(win.discriminator));
    // Admin A can start PASE with it.
    let a = t.a;
    assert!(t.w.pase(a, win.passcode).is_some());
    // A second window is refused while the first is in use.
    let now = t.w.now;
    assert!(matches!(
        t.w.node.open_joint_commissioning_window(300, now),
        Err(JointFabricError::Refused(_))
    ));
}

/// A fail-safe that expires after AddICAC undoes it, with the Joint
/// Fabric's fabric.
// req: CORE-11.25.5.1-001, CORE-11.25.5.1-002
#[test]
fn fail_safe_expiry_undoes() {
    let mut t = setup();
    let (_, ca) = t.jcm_to_case();
    let (_, csr) = csr_of(&t.csr_request(ca));
    let x = t.cross_sign(&csr.unwrap());
    assert_eq!(icac_status(&t.add_icac(ca, &x)), 0);
    t.w.advance(std::time::Duration::from_secs(200));
    assert_eq!(t.w.node.administrator_fabric_index(), Some(t.fb));
    assert_eq!(t.w.node.joint_fabric_icac(), None);
    assert_eq!(t.w.node.joint_fabric_txt(), Some(1));
    let (b, cb) = (t.b, t.cb);
    assert_eq!(t.admin_fabric(b, cb), u(t.fb.into()));
}

/// Leaving the Joint Fabric: what the node held for it goes, and it is
/// available again; the state is kept across restarts until then.
// req: CORE-11.25.5.1-002, CORE-12.2.7-005
#[test]
fn removal_and_restart() {
    let mut t = setup();
    let (fa, ca) = t.jcm_to_case();
    let (_, csr) = csr_of(&t.csr_request(ca));
    let x = t.cross_sign(&csr.unwrap());
    assert_eq!(icac_status(&t.add_icac(ca, &x)), 0);
    assert_eq!(t.w.complete(t.a, ca), 0);
    t.w.node.take_joint_fabric_events();
    let T { w, .. } = t;
    let mut w = w.restart();
    let b = w.admin();
    let mut d = std::mem::replace(&mut w.drbg, drbg());
    w.admins[b].join_fabric(&mut d);
    w.drbg = d;
    w.node
        .set_joint_fabric_signer(Box::new(KeySigner::new(vector_key("icac"))))
        .unwrap();
    assert_eq!(w.node.administrator_fabric_index(), Some(fa));
    assert_eq!(w.node.joint_fabric_icac().unwrap().icac, x);
    assert_eq!(w.node.joint_fabric_txt(), Some(2));
    let cb = w.case(b, NODE).unwrap();
    let r = w
        .invoke(
            b,
            cb,
            oc::ID,
            oc::cmd::REMOVE_FABRIC,
            fields(&[(0, u(fa.into()))]),
            Some(oc::cmd::NOC_RESPONSE),
        )
        .unwrap();
    assert!(response(&r).is_ok());
    assert_eq!(w.node.administrator_fabric_index(), None);
    assert_eq!(w.node.joint_fabric_icac(), None);
    assert_eq!(w.node.joint_fabric_txt(), Some(1));
    assert_eq!(
        w.node.take_joint_fabric_events(),
        vec![JointFabricEvent::Left { fabric: fa }]
    );
}

/// The anchor's side of the Anchor Transfer.
// req: CORE-11.25.6.6-001, CORE-11.25.6.7-001, CORE-11.25.6.8-001, CORE-12.2.6-006, CORE-12.2.6-007, CORE-12.2.6-008, CORE-4.3.1.13-007, CORE-4.3.1.13-001
#[test]
fn anchor_transfer() {
    let mut t = setup_with(Role::AnchorDatastore);
    assert_eq!(t.w.node.joint_fabric_txt(), Some(14));
    // The candidate: an administrator of the Joint Fabric reaching the
    // node on its fabric. The node, here, sits on admin A's fabric too.
    let (fa, ca) = t.jcm_to_case();
    assert_eq!(t.w.complete(t.a, ca), 0);
    // The node joined no Joint Fabric by AddICAC; it stays the anchor.
    assert_eq!(t.w.node.joint_fabric_txt(), Some(14));
    let req = |t: &mut T, s| {
        let r = t.invoke(
            t.a,
            s,
            cmd::TRANSFER_ANCHOR_REQUEST,
            fields(&[]),
            Some(cmd::TRANSFER_ANCHOR_RESPONSE),
        );
        match response(&r) {
            Ok((c, f)) => {
                assert_eq!(c, cmd::TRANSFER_ANCHOR_RESPONSE);
                Ok(field(&f, 0).cloned().unwrap())
            }
            Err(s) => Err(s),
        }
    };
    // Without the user's consent.
    assert_eq!(req(&mut t, ca), Ok(u(2)));
    t.w.node.set_anchor_transfer_consent(true).unwrap();
    // With Datastore entries pending.
    t.w.node.set_joint_fabric_datastore_busy(true).unwrap();
    assert_eq!(req(&mut t, ca), Ok(u(1)));
    t.w.node.set_joint_fabric_datastore_busy(false).unwrap();
    // Completion before any transfer.
    let r = t.invoke(t.a, ca, cmd::TRANSFER_ANCHOR_COMPLETE, fields(&[]), None);
    assert_eq!(status(&r), StatusIB::new(Status::INVALID_IN_STATE));
    assert_eq!(req(&mut t, ca), Ok(u(0)));
    assert_eq!(
        t.w.node.take_joint_fabric_events(),
        vec![JointFabricEvent::AnchorTransferStarted {
            fabric: fa,
            node: ADMIN_A
        }]
    );
    // The node stops advertising its roles meanwhile, but keeps the key.
    assert_eq!(t.w.node.joint_fabric_txt(), Some(0));
    // A second request while one runs.
    assert_eq!(
        req(&mut t, ca),
        Err(StatusIB::new(Status::INVALID_IN_STATE))
    );
    let r = t.invoke(t.a, ca, cmd::TRANSFER_ANCHOR_COMPLETE, fields(&[]), None);
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(
        t.w.node.take_joint_fabric_events(),
        vec![JointFabricEvent::AnchorTransferCompleted {
            fabric: fa,
            node: ADMIN_A
        }]
    );
    assert_eq!(t.w.node.joint_fabric_txt(), Some(2));
    // Not the anchor any more.
    assert_eq!(
        req(&mut t, ca),
        Err(StatusIB::new(Status::INVALID_IN_STATE))
    );
}

/// TransferAnchorRequest needs a requester with the Administrator CAT.
// req: CORE-12.2.6-006
#[test]
fn anchor_transfer_needs_administrator() {
    let mut t = setup_with(Role::Anchor);
    assert_eq!(t.w.node.joint_fabric_txt(), Some(6));
    let (_, _) = t.jcm_to_case();
    // CASE again with only the Anchor CAT.
    let ca = t.case_a(&[anchor_cat()]);
    t.w.node.set_anchor_transfer_consent(true).unwrap();
    let r = t.invoke(
        t.a,
        ca,
        cmd::TRANSFER_ANCHOR_REQUEST,
        fields(&[]),
        Some(cmd::TRANSFER_ANCHOR_RESPONSE),
    );
    assert_eq!(status(&r), StatusIB::new(Status::UNSUPPORTED_ACCESS));
}

/// The device type takes the two Joint Fabric clusters; the cluster needs
/// a node configured for the Joint Fabric.
// req: DEV-2.9.4-001
#[test]
fn device_type() {
    let mut w = World::configured(
        CommissioningFlow::Standard,
        config(),
        MemoryStore::default(),
        std::time::Instant::now(),
    );
    let now = w.now;
    let mut e = jfa_endpoint(&w);
    e.clusters.remove(&jfa::ID);
    assert!(matches!(
        w.node.expose(b"jfa", e, now),
        Err(weft_node::runtime::ExposeError::DeviceType(_))
    ));
    let e = jfa_endpoint(&w);
    assert!(w.node.expose(b"jfa", e, now).is_ok());
    let plain = World::new(CommissioningFlow::Standard);
    assert!(plain.node.joint_fabric_administrator().is_err());
    assert!(matches!(
        World::new(CommissioningFlow::Standard)
            .node
            .set_anchor_transfer_consent(true),
        Err(JointFabricError::NotConfigured)
    ));
}

fn b_(v: &[u8]) -> Value {
    b(v)
}

/// Only the anchor runs the Joint Commissioning Method on the node: the
/// Anchor CAT is the only subject the node grants Administer to on the
/// Joint Fabric, so another administrator of Ecosystem A cannot ask for
/// the ICA CSR.
// req: CORE-12.2.5-002
#[test]
fn only_the_anchor_runs_jcm() {
    let mut t = setup();
    let (_, _) = t.jcm_to_case();
    let other = t.case_a(&[admin_cat()]);
    assert_eq!(
        status(&t.csr_request(other)),
        StatusIB::new(Status::UNSUPPORTED_ACCESS)
    );
    let anchor = t.case_a(&[anchor_cat(), admin_cat()]);
    assert_eq!(csr_of(&t.csr_request(anchor)).0, 0);
}

/// The anchor removes an administrator from the Joint Fabric with
/// RemoveFabric; the node drops what it held for it.
// req: CORE-12.2.7-001, CORE-12.2.7-003, CORE-12.2.7-005
#[test]
fn anchor_removes_administrator() {
    let mut t = setup();
    let (fa, ca) = t.jcm_to_case();
    let (_, csr) = csr_of(&t.csr_request(ca));
    let x = t.cross_sign(&csr.unwrap());
    assert_eq!(icac_status(&t.add_icac(ca, &x)), 0);
    assert_eq!(t.w.complete(t.a, ca), 0);
    t.w.node.take_joint_fabric_events();
    let a = t.a;
    // The node may close the session before answering its own removal,
    // so the answer is not looked at.
    let _ = t.w.invoke(
        a,
        ca,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        fields(&[(0, u(fa.into()))]),
        Some(oc::cmd::NOC_RESPONSE),
    );
    assert_eq!(t.w.node.joint_fabric_icac(), None);
    assert_eq!(t.w.node.administrator_fabric_index(), None);
    assert_eq!(
        t.w.node.take_joint_fabric_events(),
        vec![JointFabricEvent::Left { fabric: fa }]
    );
    // Fabric B stays.
    let (b, cb) = (t.b, t.cb);
    assert_eq!(t.admin_fabric(b, cb), Value::Null);
}

/// An Anchor Transfer in progress survives a restart: the node keeps its
/// roles out of the JF key and the candidate can still complete it.
// req: CORE-12.2.6-006, CORE-11.25.6.8-001, CORE-4.3.1.13-001
#[test]
fn anchor_transfer_across_restart() {
    let mut t = setup_with(Role::AnchorDatastore);
    let (_, ca) = t.jcm_to_case();
    assert_eq!(t.w.complete(t.a, ca), 0);
    t.w.node.set_anchor_transfer_consent(true).unwrap();
    let r = t.invoke(
        t.a,
        ca,
        cmd::TRANSFER_ANCHOR_REQUEST,
        fields(&[]),
        Some(cmd::TRANSFER_ANCHOR_RESPONSE),
    );
    assert_eq!(field(&response(&r).unwrap().1, 0), Some(&u(0)));
    assert_eq!(t.w.node.joint_fabric_txt(), Some(0));
    let T { w, fb, anchor, .. } = t;
    let mut w = w.restart();
    let b = w.admin();
    let mut d = std::mem::replace(&mut w.drbg, drbg());
    w.admins[b].join_fabric(&mut d);
    w.drbg = d;
    let a = w.admin();
    let now = w.now;
    let e = jfa_endpoint(&w);
    let n = w.node.expose(b"jfa", e, now).unwrap();
    let cb = w.case(b, NODE).unwrap();
    let mut t = T {
        w,
        b,
        cb,
        fb,
        a,
        anchor,
        n,
    };
    assert_eq!(t.w.node.joint_fabric_txt(), Some(0));
    let ca = t.case_a(&[anchor_cat(), admin_cat()]);
    let r = t.invoke(t.a, ca, cmd::TRANSFER_ANCHOR_COMPLETE, fields(&[]), None);
    assert_eq!(status(&r), StatusIB::SUCCESS);
    assert_eq!(t.w.node.joint_fabric_txt(), Some(2));
}

/// Losing its own ecosystem's fabric before joining a Joint Fabric nulls
/// AdministratorFabricIndex but is no leaving of a Joint Fabric.
// req: CORE-11.25.5.1-002
#[test]
fn own_fabric_removed_before_joining() {
    let mut t = setup();
    let (b, cb, fb) = (t.b, t.cb, t.fb);
    let _ = t.w.invoke(
        b,
        cb,
        oc::ID,
        oc::cmd::REMOVE_FABRIC,
        fields(&[(0, u(fb.into()))]),
        Some(oc::cmd::NOC_RESPONSE),
    );
    assert_eq!(t.w.node.administrator_fabric_index(), None);
    assert_eq!(t.w.node.take_joint_fabric_events(), vec![]);
    assert_eq!(t.w.node.joint_fabric_txt(), Some(1));
}
