//! The Joint Fabric (Core 12.2) driven by Weft controllers against Weft
//! nodes, in process: the Joint Commissioning Method from the anchor's
//! commissioner, the joining administrator's ecosystem, and the checks
//! and refusals on the way.

mod support;

use std::time::{Duration, Instant};

use support::*;
use weft_cert::{ChainTime, MatterCert};
use weft_controller::admin::{EnhancedWindow, TrustAnchor};
use weft_controller::commissioner::{Commissioner, Config, Event, Target};
use weft_controller::commissioning::{
    Answer, Params, Question, Reason, Reply, Request, Restart, Step,
};
use weft_controller::issuer::{Authority, Cat, Signer};
use weft_controller::joint_fabric::{self as jf, ConsentRequest, ConsentScope, Jcm, JcmFailure};
use weft_crypto::{Drbg, KeyPair};
use weft_im::engine::model::{Cluster, Endpoint};
use weft_im::model::cluster::{ClusterDef, ClusterInstance, InstanceConfig};
use weft_message::SessionHandle;
use weft_node::clusters::joint_fabric_datastore::client::View;
use weft_node::clusters::joint_fabric_datastore::{
    self as jfds, AclPrivilege, AdminEntry, DatastoreState, EpochKey, Formation, GroupEntry,
    GroupKeySet, StatusEntry,
};
use weft_node::joint_fabric::{
    self as node_jf, AnchorCa, FabricRef, JointFabricEvent, KeySigner, Role, Validity,
};
use weft_node::runtime::Config as NodeConfig;

/// The Anchor Fabric's Fabric ID.
const ANCHOR_FABRIC: u64 = 0x0000_0000_0000_A0A0;
/// The anchor's VendorID.
const ANCHOR_VENDOR: u16 = 0xFFF4;
/// The JFA endpoint of the anchor's own administrator node.
const OWN_ENDPOINT: u16 = 1;

const VALIDITY: Validity = Validity {
    not_before: AT - 3600,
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

fn jfa_endpoint(w: &World) -> Endpoint {
    let mut e = Endpoint {
        device_types: vec![(node_jf::DEVICE_TYPE, 1)],
        ..Default::default()
    };
    e.clusters.insert(
        weft_node::clusters::joint_fabric_administrator::ID,
        w.node.joint_fabric_administrator().unwrap(),
    );
    e.clusters.insert(
        0x0752,
        Cluster {
            instance: ClusterInstance::new(&DATASTORE_DEF, &InstanceConfig::default(), 0).unwrap(),
            server: None,
        },
    );
    e
}

/// An authority whose ICAC is an Anchor ICAC, on the Anchor Fabric.
fn anchor_authority(d: &mut Drbg) -> Authority {
    anchor_authority_with(0xA0A0_0001, None, d)
}

/// The same with a root of this rcac-id, and this IPK for the Anchor
/// Fabric when given.
fn anchor_authority_with(root_id: u64, ipk: Option<[u8; 16]>, d: &mut Drbg) -> Authority {
    let base = Authority::new(root_id, None, validity(), d).unwrap();
    let root = Signer {
        key: base.root().key.clone(),
        cert: base.root().cert.clone(),
    };
    let rcac = base.rcac();
    let ica = KeyPair::generate(d);
    let icac = node_jf::issue_anchor_icac(
        &AnchorCa {
            rcac: &rcac,
            key: &root.key,
            fabric_id: ANCHOR_FABRIC,
        },
        &ica.public_key().to_uncompressed(),
        1,
        VALIDITY,
        d,
    )
    .unwrap();
    let mut a = Authority::from_parts(
        root,
        Some(Signer {
            key: ica,
            cert: MatterCert::decode(&icac).unwrap(),
        }),
        validity(),
    );
    match ipk {
        Some(ipk) => a
            .restore_fabric(weft_controller::issuer::Fabric {
                fabric_id: ANCHOR_FABRIC,
                ipk,
                allocated: Default::default(),
            })
            .unwrap(),
        None => {
            a.new_fabric(Some(ANCHOR_FABRIC), d).unwrap();
        }
    }
    a
}

/// A commissioner on the Anchor Fabric holding `cats`.
fn anchor_commissioner(now: Instant, seed: &[u8], cats: Vec<Cat>) -> Commissioner {
    let mut d = Drbg::new(seed);
    let a = anchor_authority(&mut d);
    on_fabric(a, cats, now, d)
}

fn on_fabric(a: Authority, cats: Vec<Cat>, now: Instant, d: Drbg) -> Commissioner {
    let fabric = a.fabrics()[0].fabric_id;
    let mut c = Commissioner::new(
        a,
        trust(),
        Config {
            fabric_id: Some(fabric),
            cats,
            ..Default::default()
        },
        d,
        now,
    )
    .unwrap();
    c.set_utc(unix_us(AT), now);
    c
}

fn admin_cat(v: u16) -> Cat {
    Cat::new(node_jf::ADMINISTRATOR_CAT_ID, v).unwrap()
}

fn anchor_cat(v: u16) -> Cat {
    Cat::new(node_jf::ANCHOR_CAT_ID, v).unwrap()
}

/// The anchor's Datastore as read: the two CAT groups at these versions.
fn view(admin: u16, anchor: u16, state: DatastoreState) -> View {
    let g = |group, cat, v| GroupEntry {
        group,
        name: String::new(),
        key_set: None,
        cat: Some(cat),
        cat_version: Some(v),
        permission: AclPrivilege::Administer,
    };
    View {
        anchor_root_ca: Vec::new(),
        anchor_node: 1,
        anchor_vendor: ANCHOR_VENDOR,
        name: "Home".into(),
        key_sets: Vec::new(),
        groups: vec![
            g(1, node_jf::ADMINISTRATOR_CAT_ID, admin),
            g(2, node_jf::ANCHOR_CAT_ID, anchor),
        ],
        nodes: Vec::new(),
        admins: Vec::new(),
        status: StatusEntry::new(state, 0),
        endpoint_groups: Vec::new(),
        bindings: Vec::new(),
        node_key_sets: Vec::new(),
        acls: Vec::new(),
        endpoints: Vec::new(),
    }
}

/// The ledger's root for a fabric's VendorID.
fn ledger_root(rcac: &[u8]) -> TrustAnchor {
    TrustAnchor {
        certificate: MatterCert::decode(rcac).unwrap().to_x509(),
        is_root: true,
        is_vid_verification_signer: false,
    }
}

fn filter() -> weft_controller::discovery::Filter {
    weft_controller::discovery::Filter {
        discriminator: weft_controller::discovery::Discriminator::Long(DISCRIMINATOR),
        vendor_product: Some((0xFFF1, 0x8000)),
    }
}

/// Commissions the node by admin `i` with `p`.
fn commission(w: &mut World, i: usize, target: Target, passcode: u32, p: Params) -> Event {
    let now = w.now;
    assert!(w.admins[i].commission(target, passcode, p, now));
    w.until(i, Duration::from_secs(300), |e| {
        matches!(e, Event::Done(_) | Event::Question(_))
    })
    .expect("an outcome")
}

/// Runs a request on `s` and waits for its reply.
fn request(w: &mut World, i: usize, s: SessionHandle, r: Request) -> Reply {
    let now = w.now;
    w.admins[i].request(s, r, now).expect("sent");
    match w.until(i, Duration::from_secs(60), |e| {
        matches!(e, Event::Reply(..))
    }) {
        Some(Event::Reply(_, r)) => r,
        e => panic!("no reply: {e:?}"),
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

/// The joining administrator: a node of ecosystem B, commissioned on
/// Fabric B by B's commissioner (admin 0), with its JFA endpoint (when
/// `with_jfa`), its ICA key, AdministratorFabricIndex naming Fabric B and
/// a Joint Commissioning window open; and A's anchor commissioner
/// (admin 1).
struct Jw {
    w: World,
    fb: u8,
    endpoint: Option<u16>,
    window: EnhancedWindow,
}

fn joining(with_jfa: bool) -> Jw {
    let mut cfg = NodeConfig::new("eth0");
    cfg.joint_fabric = Some(node_jf::Config::default());
    let mut w = World::configured(cfg);
    // An administrator of its own fabric: its NOC there carries the
    // Administrator CAT.
    let mut p = w.c().params(ADMIN_VENDOR);
    p.cats = vec![admin_cat(1)];
    let Event::Done(r) = commission(&mut w, 0, Target::Discover(filter()), PASSCODE, p) else {
        panic!()
    };
    let c = r.unwrap();
    let now = w.now;
    let ica = w.admins[0].authority().intermediate().unwrap().key.clone();
    w.node
        .set_joint_fabric_signer(Box::new(KeySigner::new(ica)))
        .unwrap();
    w.node
        .set_administrator_fabric_index(Some(c.fabric_index), now)
        .unwrap();
    let endpoint = with_jfa.then(|| {
        let e = jfa_endpoint(&w);
        w.node.expose(b"jfa", e, now).unwrap()
    });
    // Step 1.a, 2: B's commissioner opens the window, after its user
    // agreed, with a new random passcode.
    let window = EnhancedWindow::new(180, 1000, w.admins[0].drbg());
    if let Some(ep) = endpoint {
        let s = connect(&mut w, 0, c.node_id);
        let consent = ConsentRequest::new(ConsentScope::OpenWindow { node: c.node_id }).accept();
        let r = jf::open_joint_window(&consent, ep, &window).unwrap();
        let Reply::Invoke(Some(weft_im::InvokeResponse::Status(st))) = request(&mut w, 0, s, r)
        else {
            panic!()
        };
        assert_eq!(st.status.status, weft_im::Status::SUCCESS);
    } else {
        // Without the cluster, the ecosystem opens an ordinary window.
        let s = connect(&mut w, 0, c.node_id);
        let r = request(&mut w, 0, s, window.request());
        assert!(matches!(r, Reply::Invoke(_)), "{r:?}");
    }
    let now = w.now;
    let a = anchor_commissioner(now, b"anchor", vec![anchor_cat(1), admin_cat(1)]);
    w.admins.push(a);
    w.events.push(Vec::new());
    Jw {
        fb: c.fabric_index,
        w,
        endpoint,
        window,
    }
}

impl Jw {
    /// A's JCM parameters, with B's root in the ledger under B's VendorID.
    fn jcm(&mut self, consent: jf::Consent) -> Jcm {
        let rcac = self.w.admins[0].authority().rcac();
        Jcm {
            consent,
            own_endpoint: OWN_ENDPOINT,
            trust_anchors: vec![(ADMIN_VENDOR, ledger_root(&rcac))],
            vendor_names: vec![(ADMIN_VENDOR, "Ecosystem B".into())],
            icac_id: 7,
            validity: VALIDITY,
        }
    }

    fn offer(&self) -> jf::JcmOffer {
        jf::jcm_offer(&self.window.manual_code().encode()).unwrap()
    }

    fn params(&mut self, jcm: Jcm, v: &View) -> Params {
        let mut base = self.w.admins[1].params(ANCHOR_VENDOR);
        base.fabric_label = "Joint".into();
        jf::jcm_params(base, jcm, v).unwrap()
    }

    /// Starts the method; the first outcome.
    fn start(&mut self, p: Params) -> Event {
        let o = self.offer();
        commission(&mut self.w, 1, Target::Discover(o.filter), o.passcode, p)
    }

    fn answer(&mut self, a: Answer) -> Event {
        let now = self.w.now;
        self.w.admins[1].answer(a, now);
        self.w
            .until(1, Duration::from_secs(300), |e| {
                matches!(e, Event::Done(_) | Event::Question(_))
            })
            .expect("an outcome")
    }
}

fn failed(e: Event) -> weft_controller::commissioning::Failed {
    match e {
        Event::Done(r) => match *r {
            Err(f) => f,
            Ok(c) => panic!("succeeded: {c:?}"),
        },
        e => panic!("not done: {e:?}"),
    }
}

/// The whole method as Ecosystem A's anchor runs it against a Weft node
/// that is Ecosystem B's administrator: the payload B's ecosystem shows,
/// the consent, the commissioning flow with the JCM steps in it, the
/// user's agreement naming B's vendor, the NOC with the Datastore's CAT
/// versions, and the cross-signed ICAC.
// req: CORE-12.2.5-008, CORE-12.2.5-009, CORE-12.2.5-014, CORE-12.2.5-015, CORE-12.2.5-016, CORE-12.2.5-018, CORE-12.2.5-020, CORE-12.2.5-024, CORE-12.2.5.1-001, CORE-12.2.5.1-002, CORE-12.2.6-001, CORE-12.2.6-002
#[test]
fn joint_commissioning_method() {
    let mut t = joining(true);
    // Step 3: the payload is offered as the start of the method, and the
    // user is asked first.
    let offer = t.offer();
    assert!(matches!(
        offer.consent.scope,
        ConsentScope::Commission { .. }
    ));
    let consent = offer.consent.accept();
    let jcm = t.jcm(consent);
    // The Datastore's groups are at versions 3 (Administrator) and 2
    // (Anchor).
    let v = view(3, 2, DatastoreState::Committed);
    let p = t.params(jcm, &v);
    assert_eq!(p.cats, vec![admin_cat(3)]);
    assert_eq!(p.case_admin_subject, node_jf::anchor_subject(2));
    // The anchor's commissioner holds the Anchor CAT at version 2 for the
    // CASE step.
    let now = t.w.now;
    let mut d = Drbg::new(b"anchor 2");
    let a = anchor_authority(&mut d);
    t.w.admins[1] = on_fabric(a, vec![anchor_cat(2), admin_cat(3)], now, d);

    let e = t.start(p);
    // Step 4.d: the user is asked, with B's vendor's name.
    let Event::Question(Question::JointFabric(q)) = e else {
        panic!("{e:?}")
    };
    assert_eq!(q.fabric_index, t.fb);
    assert_eq!(q.vendor_id, ADMIN_VENDOR);
    assert_eq!(q.vendor_name, "Ecosystem B");
    assert_eq!(
        q.fabric_id,
        t.w.admins[0].fabric_id(),
        "Fabric B is the one onboarded"
    );
    let e = t.answer(Answer::Proceed);
    let Event::Done(r) = e else { panic!("{e:?}") };
    let c = r.unwrap();
    let joined = c.joint.clone().expect("JCM ran");
    assert_eq!(joined.endpoint, t.endpoint.unwrap());
    // The node holds the cross-signed ICAC for Fabric A, which now is its
    // AdministratorFabricIndex; its NOC there has the Administrator CAT
    // at the Datastore's version, and the anchor holds Administer through
    // the Anchor CAT.
    let held = t.w.node.joint_fabric_icac().unwrap();
    assert_eq!(held.icac, joined.cross_signed_icac);
    assert_eq!(t.w.node.administrator_fabric_index(), Some(c.fabric_index));
    let ev = t.w.node.take_joint_fabric_events();
    assert!(ev.contains(&JointFabricEvent::Joined {
        fabric: c.fabric_index,
        vendor_id: ANCHOR_VENDOR
    }));
    assert!(ev.iter().any(|e| matches!(
        e,
        JointFabricEvent::Announced {
            endpoint: OWN_ENDPOINT,
            ..
        }
    )));
    let core = t.w.node.core();
    let f = core.fabrics.get(c.fabric_index).unwrap();
    assert_eq!(f.fabric_id, ANCHOR_FABRIC);
    assert_eq!(f.label, "Joint", "the original steps ran: fabric label");
    let noc = MatterCert::decode(&f.noc).unwrap();
    assert_eq!(
        noc.subject.cats(),
        vec![node_jf::cat(node_jf::ADMINISTRATOR_CAT_ID, 3)]
    );
    assert!(!core.fail_safe_armed(), "CommissioningComplete ran");
    // The cross-signed ICAC carries B's ICA key, under A's root.
    let x = MatterCert::decode(&joined.cross_signed_icac).unwrap();
    let b_icac = t.w.admins[0].authority().icac().unwrap();
    assert_eq!(
        x.public_key,
        MatterCert::decode(&b_icac).unwrap().public_key
    );
    assert_eq!(x.subject.fabric_id(), Some(ANCHOR_FABRIC));
}

/// Consent is needed on both sides, each for its own step.
// req: CORE-12.2.5.1-001, CORE-12.2.5.1-002
#[test]
fn consent_scopes() {
    let mut t = joining(true);
    let wrong = ConsentRequest::new(ConsentScope::OpenWindow { node: 1 }).accept();
    let jcm = t.jcm(wrong.clone());
    let base = t.w.admins[1].params(ANCHOR_VENDOR);
    assert_eq!(
        jf::jcm_params(base, jcm, &view(1, 1, DatastoreState::Committed)).unwrap_err(),
        JcmFailure::NoConsent
    );
    let commission = ConsentRequest::new(ConsentScope::Commission { discriminator: 1 }).accept();
    assert_eq!(
        jf::open_joint_window(&commission, 1, &t.window).unwrap_err(),
        JcmFailure::NoConsent
    );
    assert!(jf::open_joint_window(&wrong, 1, &t.window).is_ok());
}

/// Step 4.a.i: a commissionee without the Joint Fabric Administrator ends
/// the method, which goes no further than the read.
// req: CORE-12.2.5-009, CORE-12.2.5-010
#[test]
fn no_joint_fabric_administrator() {
    let mut t = joining(false);
    let consent = t.offer().consent.accept();
    let jcm = t.jcm(consent);
    let p = t.params(jcm, &view(1, 1, DatastoreState::Committed));
    let f = failed(t.start(p));
    assert_eq!(f.step, Step::Joint);
    assert_eq!(
        f.reason,
        Reason::Joint(JcmFailure::NoJointFabricAdministrator)
    );
    assert_eq!(f.restart, Restart::None);
    assert!(!t.w.node.core().fail_safe_armed(), "fail-safe ended");
    assert_eq!(t.w.node.core().fabrics.len(), 1);
}

/// Step 4.c.i: Fabric B's VendorID cannot be verified (the ledger has no
/// root for it), and the method ends.
// req: CORE-12.2.5-014
#[test]
fn vendor_id_not_verified() {
    let mut t = joining(true);
    let consent = t.offer().consent.accept();
    let mut jcm = t.jcm(consent);
    jcm.trust_anchors.clear();
    let p = t.params(jcm, &view(1, 1, DatastoreState::Committed));
    let f = failed(t.start(p));
    assert_eq!(f.step, Step::Joint);
    assert!(matches!(f.reason, Reason::Joint(JcmFailure::VendorId(_))));
    assert_eq!(f.restart, Restart::None);
    assert_eq!(t.w.node.core().fabrics.len(), 1);
}

/// Step 4.d: the user says no, or the vendor has no name to show.
// req: CORE-12.2.5-015, CORE-12.2.5-016
#[test]
fn user_declines() {
    let mut t = joining(true);
    let consent = t.offer().consent.accept();
    let jcm = t.jcm(consent);
    let p = t.params(jcm, &view(1, 1, DatastoreState::Committed));
    let Event::Question(Question::JointFabric(_)) = t.start(p) else {
        panic!()
    };
    let f = failed(t.answer(Answer::Decline));
    assert_eq!(f.reason, Reason::Declined);
    assert_eq!(f.restart, Restart::None);
    assert_eq!(t.w.node.core().fabrics.len(), 1, "nothing was added");

    let mut t = joining(true);
    let consent = t.offer().consent.accept();
    let mut jcm = t.jcm(consent);
    jcm.vendor_names.clear();
    let p = t.params(jcm, &view(1, 1, DatastoreState::Committed));
    let f = failed(t.start(p));
    assert_eq!(f.reason, Reason::Joint(JcmFailure::UnknownVendorName));
}

/// Steps 5.a.i and 5.b.i: AddNOC refused for want of the Administrator
/// CAT or of the Anchor CAT as CaseAdminSubject ends the method.
// req: CORE-12.2.5-022, CORE-12.2.5-026, CORE-12.2.5-021, CORE-12.2.5-025
#[test]
fn add_noc_refusals_end_the_method() {
    for (cats, subject, code) in [
        (Vec::new(), node_jf::anchor_subject(1), 3),
        (vec![admin_cat(1)], node_jf::administrator_subject(1), 6),
    ] {
        let mut t = joining(true);
        let consent = t.offer().consent.accept();
        let jcm = t.jcm(consent);
        let mut p = t.params(jcm, &view(1, 1, DatastoreState::Committed));
        p.cats = cats;
        p.case_admin_subject = subject;
        let Event::Question(_) = t.start(p) else {
            panic!()
        };
        let f = failed(t.answer(Answer::Proceed));
        assert_eq!(f.step, Step::AddNoc);
        assert_eq!(f.reason, Reason::NocStatus(code));
        assert_eq!(f.restart, Restart::None);
        assert_eq!(t.w.node.core().fabrics.len(), 1);
        assert!(t.w.node.joint_fabric_icac().is_none());
    }
}

/// While the Datastore is read-only for an Anchor Transfer, no node is
/// commissioned onto the Joint Fabric.
// req: CORE-12.2.6-009
#[test]
fn no_commissioning_while_read_only() {
    let v = view(1, 1, DatastoreState::DeletePending);
    assert_eq!(jf::may_commission(&v), Err(JcmFailure::DatastoreReadOnly));
    let consent = ConsentRequest::new(ConsentScope::Commission { discriminator: 1 }).accept();
    let jcm = Jcm {
        consent,
        own_endpoint: 1,
        trust_anchors: Vec::new(),
        vendor_names: Vec::new(),
        icac_id: 1,
        validity: VALIDITY,
    };
    let base = Params::new(ANCHOR_FABRIC, 1, ANCHOR_VENDOR);
    assert_eq!(
        jf::jcm_params(base, jcm, &v).unwrap_err(),
        JcmFailure::DatastoreReadOnly
    );
    assert_eq!(
        jf::follow(Some(DatastoreState::DeletePending), None),
        Some(jf::Follow::StopCommissioning)
    );
    assert!(jf::may_commission(&view(1, 1, DatastoreState::Committed)).is_ok());
}

// ----- a node on the Anchor Fabric, and controllers beside the anchor's ---------

/// Another controller under the anchor's CA, on the Anchor Fabric,
/// holding `cats`.
fn beside(w: &mut World, seed: &[u8], cats: Vec<Cat>) -> Commissioner {
    let now = w.now;
    let src = w.admins[0].authority();
    let root = Signer {
        key: src.root().key.clone(),
        cert: src.root().cert.clone(),
    };
    let ica = src.intermediate().map(|i| Signer {
        key: i.key.clone(),
        cert: i.cert.clone(),
    });
    let mut a = Authority::from_parts(root, ica, validity());
    a.restore_fabric(src.fabrics()[0].clone()).unwrap();
    on_fabric(a, cats, now, Drbg::new(seed))
}

/// A node on the Anchor Fabric, commissioned by the anchor's commissioner
/// (admin 0) with `cats` and the Administrator CAT as CaseAdminSubject,
/// with a JFA endpoint whose AdministratorFabricIndex names that fabric
/// when `role` is given, and a Datastore.
struct Aw {
    w: World,
    fa: u8,
    node: u64,
    endpoint: u16,
}

fn on_anchor_fabric(role: Option<Role>, cats: Vec<Cat>) -> Aw {
    let mut cfg = NodeConfig::new("eth0");
    if let Some(role) = role {
        cfg.joint_fabric = Some(node_jf::Config { role });
        cfg.root.joint_fabric_datastore = Some(Default::default());
    }
    let mut w = World::configured(cfg);
    let now = w.now;
    w.admins[0] = anchor_commissioner(now, b"anchor", vec![anchor_cat(1), admin_cat(1)]);
    let mut p = w.admins[0].params(ANCHOR_VENDOR);
    p.cats = cats;
    p.case_admin_subject = node_jf::administrator_subject(1);
    let Event::Done(r) = commission(&mut w, 0, Target::Discover(filter()), PASSCODE, p) else {
        panic!()
    };
    let c = r.unwrap();
    let now = w.now;
    let mut endpoint = 0;
    if role.is_some() {
        let e = jfa_endpoint(&w);
        endpoint = w.node.expose(b"jfa", e, now).unwrap();
        w.node
            .set_administrator_fabric_index(Some(c.fabric_index), now)
            .unwrap();
    }
    Aw {
        w,
        fa: c.fabric_index,
        node: c.node_id,
        endpoint,
    }
}

fn command_fields(r: Reply) -> weft_tlv::Value {
    match r {
        Reply::Invoke(Some(weft_im::InvokeResponse::Command(c))) => c.fields.unwrap(),
        r => panic!("{r:?}"),
    }
}

/// Step 6.b on the joining administrator: after the announcement it reads
/// the announcer's AdministratorFabricIndex, checks that the fabric named
/// is the one it reached the announcer over, and verifies its VendorID.
// req: CORE-12.2.5-030
#[test]
fn joining_administrator_checks_the_anchor() {
    let mut t = on_anchor_fabric(
        Some(Role::AnchorDatastore),
        vec![anchor_cat(1), admin_cat(1)],
    );
    let b = beside(&mut t.w, b"admin b", vec![admin_cat(1)]);
    t.w.admins.push(b);
    t.w.events.push(Vec::new());
    let s = connect(&mut t.w, 1, t.node);
    let reports = match request(&mut t.w, 1, s, jf::anchor_fabric_read(t.endpoint)) {
        Reply::Read(r) => r,
        r => panic!("{r:?}"),
    };
    let own = FabricRef {
        root_public_key: *t.w.admins[1].credentials().root_public_key(),
        fabric_id: ANCHOR_FABRIC,
    };
    let mut d = Drbg::new(b"vid");
    // A fabric other than the one B reached A over does not do.
    let other = FabricRef {
        fabric_id: 0x1234,
        ..own
    };
    assert_eq!(
        jf::check_announcer(&reports, t.endpoint, &other, &mut d).unwrap_err(),
        JcmFailure::FabricMismatch
    );
    let (ev, c, req) = jf::check_announcer(&reports, t.endpoint, &own, &mut d).unwrap();
    assert_eq!(ev.fabric_index, t.fa);
    let f = command_fields(request(&mut t.w, 1, s, req));
    let challenge = t.w.admins[1].attestation_challenge(s).unwrap();
    let rcac = t.w.admins[0].authority().rcac();
    let anchors = [(ANCHOR_VENDOR, ledger_root(&rcac))];
    jf::verify_fabric_vendor(&ev, &c, &challenge, &f, &anchors, AT).unwrap();
    // A VendorID the ledger cannot back fails the procedure.
    assert!(matches!(
        jf::verify_fabric_vendor(&ev, &c, &challenge, &f, &[], AT),
        Err(JcmFailure::VendorId(_))
    ));
}

fn formation(anchor: u64, icac: Vec<u8>, rcac: Vec<u8>) -> Formation {
    let g = |group, cat| GroupEntry {
        group,
        name: String::new(),
        key_set: None,
        cat: Some(cat),
        cat_version: Some(1),
        permission: AclPrivilege::Administer,
    };
    Formation {
        anchor_root_ca: rcac,
        anchor_node: anchor,
        anchor_vendor: ANCHOR_VENDOR,
        name: "Home".into(),
        ipk: GroupKeySet {
            id: 0,
            epoch_keys: [
                EpochKey {
                    key: Some([7; 16]),
                    start_time: Some(0),
                },
                EpochKey::default(),
                EpochKey::default(),
            ],
        },
        anchor: AdminEntry {
            node: anchor,
            name: "Anchor".into(),
            vendor_id: ANCHOR_VENDOR,
            icac,
        },
        administrator_group: g(0x0F01, node_jf::ADMINISTRATOR_CAT_ID),
        anchor_group: g(0x0F02, node_jf::ANCHOR_CAT_ID),
    }
}

fn admin_entry(node: u64, name: &str) -> AdminEntry {
    AdminEntry {
        node,
        name: name.into(),
        vendor_id: ADMIN_VENDOR,
        icac: Vec::new(),
    }
}

/// A node with a Datastore and no network, for the steps that act on a
/// Datastore held by another administrator than the World's node.
fn datastore_node(role: Role) -> weft_node::runtime::Node<weft_node::runtime::MemoryStore> {
    let mut cfg = NodeConfig::new("eth0");
    cfg.joint_fabric = Some(node_jf::Config { role });
    cfg.root.joint_fabric_datastore = Some(Default::default());
    weft_node::runtime::Node::new(
        factory(),
        cfg,
        Default::default(),
        Some(host()),
        Instant::now(),
    )
    .unwrap()
}

/// The Anchor Transfer from the candidate's side against the anchor's
/// node: the candidate's user agrees, TransferAnchorRequest (refused while
/// the anchor's user has not agreed), the copy of the read-only Datastore,
/// its takeover with a higher Administrator CAT under the candidate's own
/// new Anchor CA, the candidate's own NOC with a higher Anchor CAT from its
/// Anchor ICAC, the other administrator (the former anchor) given the new
/// root and a NOC under it by AddTrustedRootCertificate and AddNOC, the
/// JF bits, TransferAnchorComplete, and the old fabric removed from the
/// device. Another administrator stops commissioning meanwhile.
// req: CORE-12.2.6-001, CORE-12.2.6-002, CORE-12.2.6-003, CORE-12.2.6-004, CORE-12.2.6-005, CORE-12.2.6-009, CORE-12.2.6-010, CORE-12.2.6-012
#[test]
fn anchor_transfer() {
    let mut t = on_anchor_fabric(
        Some(Role::AnchorDatastore),
        vec![anchor_cat(1), admin_cat(1)],
    );
    let now = t.w.now;
    let icac = t.w.admins[0].authority().icac().unwrap();
    let rcac = t.w.admins[0].authority().rcac();
    let (fa, a_node) = (t.fa, t.node);
    let b = beside(&mut t.w, b"candidate", vec![admin_cat(1)]);
    let b_node = b.node_id();
    t.w.admins.push(b);
    t.w.events.push(Vec::new());
    t.w.node
        .joint_fabric_datastore(now, |d| {
            d.form(fa, formation(a_node, icac.clone(), rcac.clone()))
                .unwrap();
            d.command(
                fa,
                jfds::cmd::ADD_ADMIN,
                &jfds::client::add_admin(&admin_entry(b_node, "Candidate")),
            )
            .unwrap();
        })
        .unwrap();
    let s = connect(&mut t.w, 1, a_node);

    // Step 1: no request without the candidate's user's consent.
    let wrong = ConsentRequest::new(ConsentScope::OpenWindow { node: b_node }).accept();
    assert_eq!(
        jf::transfer_anchor_request(&wrong, t.endpoint).unwrap_err(),
        JcmFailure::NoConsent
    );
    let consent = ConsentRequest::new(ConsentScope::TakeAnchor { from: a_node }).accept();
    let req = jf::transfer_anchor_request(&consent, t.endpoint).unwrap();
    // The consent is mutual: the anchor's user has not agreed yet.
    let f = command_fields(request(&mut t.w, 1, s, req.clone()));
    assert_eq!(jf::transfer_status(&f), Some(2));
    t.w.node.set_anchor_transfer_consent(true).unwrap();
    let f = command_fields(request(&mut t.w, 1, s, req));
    assert_eq!(jf::transfer_status(&f), Some(0));
    // The anchor's application makes the Datastore read-only (step 2.d).
    assert!(t.w.node.take_joint_fabric_events().iter().any(|e| matches!(
        e,
        JointFabricEvent::AnchorTransferStarted { node, .. } if *node == b_node
    )));
    let now = t.w.now;
    t.w.node
        .joint_fabric_datastore(now, |d| d.set_status(fa, DatastoreState::DeletePending))
        .unwrap();

    // Step 4.a: the copy, through attribute reads.
    let reports = match request(&mut t.w, 1, s, jf::datastore_read()) {
        Reply::Read(r) => r,
        r => panic!("{r:?}"),
    };
    let copy = jf::datastore_view(&reports).unwrap();
    assert_eq!(copy.status.state, DatastoreState::DeletePending);
    assert_eq!(copy.admins.len(), 2);
    // Step 3.a: another administrator seeing this stops commissioning.
    assert_eq!(
        jf::follow(Some(copy.status.state), None),
        Some(jf::Follow::StopCommissioning)
    );
    assert_eq!(
        jf::may_commission(&copy),
        Err(JcmFailure::DatastoreReadOnly)
    );

    // The candidate's own Anchor CA: a new root with an Anchor ICAC, for
    // the Joint Fabric's Fabric ID (a new Anchor CA is chosen, 12.2.6).
    // Its controller installs the Joint Fabric's IPK, the one the
    // Datastore holds.
    let mut d = Drbg::new(b"candidate root");
    let ipk = jf::joint_ipk(&copy).unwrap();
    assert_eq!(ipk, [7; 16]);
    let b_root = anchor_authority_with(0xB0B0_0001, Some(ipk), &mut d);
    let new_rcac = b_root.rcac();
    assert_ne!(new_rcac, rcac);

    // Steps 4.b to 4.d.
    let mut mine = jf::take_over(copy, b_node, ADMIN_VENDOR, Some(&new_rcac)).unwrap();
    assert_eq!(mine.status.state, DatastoreState::Committed);
    assert_eq!(mine.anchor_node, b_node);
    assert_eq!(
        mine.anchor_root_ca, new_rcac,
        "AnchorRootCA is the new root"
    );
    assert_eq!(jf::cat_versions(&mine).unwrap(), (2, 1));
    // Step 4.f: the Anchor CAT a version up for the candidate's own NOC.
    let cats = jf::new_anchor_cats(&mut mine).unwrap();
    assert_eq!(cats, vec![anchor_cat(2), admin_cat(2)]);
    // The candidate's node takes the Datastore over.
    let mut b_dev = datastore_node(Role::Administrator);
    let held = b_dev
        .joint_fabric_datastore(now, |d| {
            d.adopt(1, &mine).unwrap();
            d.store(1).map(|s| (s.anchor_node, s.admins.len()))
        })
        .unwrap();
    assert_eq!(held, Some(Some((b_node, 2))));

    // Step 4.f: the candidate's credentials under its new root, issued by
    // its Anchor ICAC with the new Anchor CAT version.
    let now = t.w.now;
    let nb = on_fabric(b_root, cats.clone(), now, d);
    t.w.admins.push(nb);
    t.w.events.push(Vec::new());
    let (own_noc, own_icac) = {
        let c = t.w.admins[2].credentials().certificates();
        (c.2.to_vec(), c.1.map(<[u8]>::to_vec))
    };
    let own_cats = MatterCert::decode(&own_noc).unwrap().subject.cats();
    assert!(own_cats.contains(&node_jf::cat(node_jf::ANCHOR_CAT_ID, 2)));
    jf::check_new_anchor(
        t.w.admins[2].node_id(),
        &own_cats,
        &own_noc,
        own_icac.as_deref(),
        &new_rcac,
        ChainTime::Trusted(AT),
    )
    .unwrap();

    // Step 4.e: the other administrators (the former anchor here) trust
    // the new root and get a NOC under it, with the new Administrator CAT
    // version, through AddTrustedRootCertificate and AddNOC over the
    // Joint Fabric; CommissioningComplete then goes over CASE on the new
    // fabric.
    let re = jf::readmit(&mine, Some(&new_rcac), &[b_node]).unwrap();
    assert_eq!(re.len(), 1);
    assert_eq!(re[0].node, a_node);
    assert_eq!(re[0].cats, vec![admin_cat(2)]);
    assert_eq!(re[0].case_admin_subject, node_jf::anchor_subject(2));
    assert_eq!(re[0].admin_vendor_id, ADMIN_VENDOR);
    assert_eq!(re[0].ipk, Some(ipk));
    let mut up = jf::NocUpdate::new(&re[0], ANCHOR_FABRIC);
    assert!(up.on_new_fabric());
    let mut next = Some(up.start());
    let mut d = Drbg::new(b"update");
    let mut sent = Vec::new();
    let mut s2 = None;
    while let Some(r) = next.take() {
        let (cluster, command) = match &r {
            Request::Invoke {
                cluster, command, ..
            } => (*cluster, *command),
            Request::Read(p) => (p[0].cluster.unwrap(), p[0].attribute.unwrap()),
            r => panic!("{r:?}"),
        };
        sent.push((cluster, command));
        // The candidate's controller on the Joint Fabric (1) until
        // AddNOC; its controller under the new root (2) after.
        let (i, session) = if (cluster, command) == (0x0030, 0x04) {
            (2, *s2.get_or_insert_with(|| connect(&mut t.w, 2, a_node)))
        } else {
            (1, s)
        };
        let reply = request(&mut t.w, i, session, r);
        next = up.next(&reply, t.w.admins[2].authority(), &mut d).unwrap();
    }
    assert_eq!(
        sent,
        vec![
            (0x0030, 0x01),
            (0x0030, 0x00),
            (0x003E, 0x0B),
            (0x003E, 0x04),
            (0x003E, 0x06),
            (0x0030, 0x04)
        ]
    );
    let s2 = s2.expect("CASE on the new fabric");
    let new_fabric = {
        let core = t.w.node.core();
        assert!(!core.fail_safe_armed(), "CommissioningComplete ran");
        assert_eq!(core.fabrics.len(), 2);
        let (i, f) = core
            .fabrics
            .iter()
            .map(|f| (f.index, f))
            .find(|(i, _)| *i != fa)
            .unwrap();
        assert_eq!(f.fabric_id, ANCHOR_FABRIC);
        assert_eq!(f.vendor_id, ADMIN_VENDOR);
        let noc = MatterCert::decode(&f.noc).unwrap();
        assert_eq!(
            noc.subject.cats(),
            vec![node_jf::cat(node_jf::ADMINISTRATOR_CAT_ID, 2)]
        );
        assert_eq!(MatterCert::decode(&f.rcac).unwrap().public_key, {
            MatterCert::decode(&new_rcac).unwrap().public_key
        });
        i
    };

    // Step 4.g: the candidate advertises Administrator, Anchor, Datastore.
    b_dev
        .set_joint_fabric_role(Role::AnchorDatastore, now)
        .unwrap();
    let jf_bits = b_dev.joint_fabric_txt().unwrap();
    assert_eq!(jf_bits, 14);

    // Step 4.h.
    let r = request(&mut t.w, 1, s, jf::transfer_anchor_complete(t.endpoint));
    assert!(
        matches!(r, Reply::Invoke(Some(weft_im::InvokeResponse::Status(ref x))) if x.status.status == weft_im::Status::SUCCESS),
        "{r:?}"
    );
    assert_eq!(t.w.node.joint_fabric_txt(), Some(2));
    assert!(t.w.node.take_joint_fabric_events().iter().any(|e| matches!(
        e,
        JointFabricEvent::AnchorTransferCompleted { node, .. } if *node == b_node
    )));

    // Step 5.d: the device leaves the fabric of the old Anchor CA, by
    // RemoveFabric over the new fabric.
    let leave = jf::leave_old_root(&[(a_node, fa)]);
    assert_eq!(leave.len(), 1);
    let f = command_fields(request(&mut t.w, 2, s2, leave[0].1.clone()));
    assert_eq!(weft_controller::fields::uint(&f, 0), Some(0));
    let core = t.w.node.core();
    assert_eq!(core.fabrics.len(), 1);
    assert!(core.fabrics.get(new_fabric).is_some());
}

/// Step 5 on another administrator, against the new anchor's node: its JF
/// key leads there, the NOC it uses carries the Anchor CAT under an
/// Anchor ICAC, and the administrator subscribes to its Datastore.
// req: CORE-12.2.6-012
#[test]
fn administrators_follow_the_new_anchor() {
    let mut cfg = NodeConfig::new("eth0");
    cfg.joint_fabric = Some(node_jf::Config {
        role: Role::AnchorDatastore,
    });
    cfg.root.joint_fabric_datastore = Some(Default::default());
    let mut w = World::configured(cfg);
    let now = w.now;
    // The new anchor's controller under its own Anchor CA commissions its
    // own node, which then hosts the Datastore.
    w.admins[0] = anchor_commissioner(now, b"new anchor", vec![anchor_cat(2), admin_cat(2)]);
    let mut p = w.admins[0].params(ADMIN_VENDOR);
    p.cats = vec![anchor_cat(2), admin_cat(2)];
    p.case_admin_subject = node_jf::administrator_subject(2);
    let Event::Done(r) = commission(&mut w, 0, Target::Discover(filter()), PASSCODE, p) else {
        panic!()
    };
    let c = r.unwrap();
    let icac = w.admins[0].authority().icac().unwrap();
    let rcac = w.admins[0].authority().rcac();
    let now = w.now;
    w.node
        .joint_fabric_datastore(now, |d| {
            d.form(c.fabric_index, formation(c.node_id, icac, rcac))
        })
        .unwrap()
        .unwrap()
        .unwrap();
    // Another administrator, already on the new root with the new
    // Administrator CAT version.
    let o = beside(&mut w, b"other", vec![admin_cat(2)]);
    w.admins.push(o);
    w.events.push(Vec::new());

    // 5.a: the JF key names the Datastore provider.
    let bits = w.node.joint_fabric_txt().unwrap();
    assert_eq!(
        jf::follow(None, Some((c.node_id, bits))),
        Some(jf::Follow::Connect { node: c.node_id })
    );
    let s = connect(&mut w, 1, c.node_id);
    // 5.b: the NOC it uses on this fabric.
    let reports = match request(&mut w, 1, s, jf::own_credentials_read()) {
        Reply::Read(r) => r,
        r => panic!("{r:?}"),
    };
    let (noc, peer_icac) = jf::credentials_of(&reports).unwrap();
    // What CASE authenticated of the peer.
    let (peer, peer_cats) = {
        let i = w.admins[1].sessions().session_info(s).unwrap();
        (i.peer_node_id, i.peer_cats.clone())
    };
    assert_eq!(peer, c.node_id);
    let rcac = w.admins[1].authority().rcac();
    let at = ChainTime::Trusted(AT);
    jf::check_new_anchor(peer, &peer_cats, &noc, peer_icac.as_deref(), &rcac, at).unwrap();
    // A NOC under the same root without the Anchor CAT (the other
    // administrator's own) is not the anchor's.
    let (own_noc, own_icac) = {
        let c = w.admins[1].credentials().certificates();
        (c.2.to_vec(), c.1.map(<[u8]>::to_vec))
    };
    let own_node = w.admins[1].node_id();
    let own_cats = MatterCert::decode(&own_noc).unwrap().subject.cats();
    assert_eq!(
        jf::check_new_anchor(
            own_node,
            &own_cats,
            &own_noc,
            own_icac.as_deref(),
            &rcac,
            at
        ),
        Err(JcmFailure::NotAnchor)
    );
    // The anchor's NOC reported by a peer that is not the anchor.
    assert_eq!(
        jf::check_new_anchor(own_node, &own_cats, &noc, peer_icac.as_deref(), &rcac, at),
        Err(JcmFailure::NotAnchor)
    );
    // An Anchor ICAC of the same root that did not sign the NOC, or a
    // certificate that is no Anchor ICAC, does not do.
    let mut d = Drbg::new(b"second anchor icac");
    let other_icac = {
        let a = w.admins[0].authority();
        node_jf::issue_anchor_icac(
            &AnchorCa {
                rcac: &rcac,
                key: &a.root().key,
                fabric_id: ANCHOR_FABRIC,
            },
            &KeyPair::generate(&mut d).public_key().to_uncompressed(),
            9,
            VALIDITY,
            &mut d,
        )
        .unwrap()
    };
    assert!(node_jf::is_anchor_icac(
        &MatterCert::decode(&other_icac).unwrap()
    ));
    assert_eq!(
        jf::check_new_anchor(peer, &peer_cats, &noc, Some(&other_icac), &rcac, at),
        Err(JcmFailure::NotAnchor)
    );
    assert_eq!(
        jf::check_new_anchor(peer, &peer_cats, &noc, Some(&rcac), &rcac, at),
        Err(JcmFailure::NotAnchor)
    );
    // 5.a: the subscription to its Datastore.
    let now = w.now;
    w.admins[1]
        .subscribe(s, jf::datastore_paths(), 0, 60, now)
        .unwrap();
    let Some(Event::Client(weft_im::engine::client::ClientEvent::Report { attributes, .. })) = w
        .until(1, Duration::from_secs(10), |e| {
            matches!(
                e,
                Event::Client(weft_im::engine::client::ClientEvent::Report { .. })
            )
        })
    else {
        panic!("no report")
    };
    let v = jf::datastore_view(&attributes).unwrap();
    assert_eq!(v.anchor_node, c.node_id);
    assert_eq!(v.status.state, DatastoreState::Committed);
}

/// Removing an administrator: the user is shown what AdminList holds and
/// agrees; RevokeCommissioning, RemoveFabric on it; its entry leaves the
/// Datastore and the Administrator CAT moves up, with the remaining
/// administrators re-admitted; and a new root, which never cross-signs
/// the removed administrator's ICAC.
// req: CORE-12.2.7-002, CORE-12.2.7-004, CORE-12.2.7.1-001
#[test]
fn administrator_removal() {
    let mut t = on_anchor_fabric(None, vec![admin_cat(1)]);
    let (x, y) = (t.node, 0x0000_0000_0000_0E05);
    let anchor = t.w.admins[0].node_id();
    let icac = t.w.admins[0].authority().icac().unwrap();
    let rcac = t.w.admins[0].authority().rcac();
    let now = t.w.now;
    let mut a_dev = datastore_node(Role::AnchorDatastore);
    let view = a_dev
        .joint_fabric_datastore(now, |d| {
            d.form(1, formation(anchor, icac, rcac)).unwrap();
            for (n, name) in [(x, "Outgoing"), (y, "Staying")] {
                d.command(
                    1,
                    jfds::cmd::ADD_ADMIN,
                    &jfds::client::add_admin(&admin_entry(n, name)),
                )
                .unwrap();
            }
            View::decode(|a| d.read(1, a).ok()).unwrap()
        })
        .unwrap()
        .unwrap();

    // The prompt shows the administrator's name and VendorID; consent for
    // another administrator does not do.
    let prompt = jf::removal_prompt(&view, x).unwrap();
    assert_eq!(
        prompt.scope,
        ConsentScope::RemoveAdministrator {
            node: x,
            name: "Outgoing".into(),
            vendor_id: ADMIN_VENDOR
        }
    );
    let other = jf::removal_prompt(&view, y).unwrap().accept();
    assert_eq!(
        jf::remove_administrator(&other, &view, x, t.fa, anchor).unwrap_err(),
        JcmFailure::NoConsent
    );
    let plan = jf::remove_administrator(&prompt.accept(), &view, x, t.fa, anchor).unwrap();

    // Step 1 on the outgoing administrator, over CASE on the Joint Fabric.
    let s = connect(&mut t.w, 0, x);
    let _ = request(&mut t.w, 0, s, plan.revoke_commissioning.clone());
    let now = t.w.now;
    t.w.admins[0].request(s, plan.remove_fabric.clone(), now);
    t.w.advance(Duration::from_secs(1));
    assert!(t.w.node.core().fabrics.is_empty(), "the fabric is gone");

    // Steps 2 and 4 on the Datastore.
    let after = a_dev
        .joint_fabric_datastore(now, |d| {
            d.command(1, plan.datastore.0, &plan.datastore.1).unwrap();
            d.command(1, plan.bump.0, &plan.bump.1).unwrap();
            View::decode(|a| d.read(1, a).ok()).unwrap()
        })
        .unwrap()
        .unwrap();
    assert!(after.admins.iter().all(|a| a.node != x));
    assert_eq!(jf::cat_versions(&after).unwrap().0, 2);
    // Step 4: the anchor's own new NOC keeps its Anchor CAT and takes the
    // new Administrator CAT version.
    assert_eq!(plan.own_cats, vec![anchor_cat(1), admin_cat(2)]);
    // Step 5: only the remaining administrator, at the new version.
    assert_eq!(plan.readmit.len(), 1);
    assert_eq!(plan.readmit[0].node, y);
    assert_eq!(plan.readmit[0].cats, vec![admin_cat(2)]);

    // 12.2.7.1: the new root re-admits and cross-signs the remaining
    // administrators only.
    assert!(plan.new_root_recommended);
    let mut d = Drbg::new(b"new root");
    let new_root = Authority::new(0xA0A0_0009, None, validity(), &mut d)
        .unwrap()
        .rcac();
    let tr = jf::root_transition(&after, &new_root, anchor, &[x]).unwrap();
    assert_eq!(tr.cross_sign, vec![y]);
    assert!(
        tr.readmit
            .iter()
            .all(|r| r.add_root.is_some() && r.node != x)
    );
}

/// The NOCs administrators issue on the Joint Fabric: only an
/// administrator issues them, and a controller granted access through a
/// Datastore group gets the group's CAT and reaches the node with it.
// req: CORE-12.2.4.1-006, CORE-12.2.4.2-004, CORE-11.24.4.9-003
#[test]
fn noc_for_a_controller() {
    let mut t = on_anchor_fabric(None, vec![]);
    let device = t.node;
    // The group the controller is granted access through, and the ACL
    // entry AddACLToNode carries to the node.
    let g = GroupEntry {
        group: 0x0101,
        name: "Lights".into(),
        key_set: None,
        cat: Some(0x0010),
        cat_version: Some(2),
        permission: AclPrivilege::Operate,
    };
    let entry = jfds::client::group_acl(&g);
    let acl = |privilege: u64, subject: u64| {
        weft_controller::fields::structure(vec![
            (1, weft_tlv::Value::Unsigned(privilege)),
            (2, weft_tlv::Value::Unsigned(2)),
            (
                3,
                weft_tlv::Value::Array(vec![weft_tlv::Element::anonymous(
                    weft_tlv::Value::Unsigned(subject),
                )]),
            ),
            (4, weft_tlv::Value::Null),
        ])
    };
    let s = connect(&mut t.w, 0, device);
    let list = weft_tlv::Value::Array(vec![
        weft_tlv::Element::anonymous(acl(5, node_jf::administrator_subject(1))),
        weft_tlv::Element::anonymous(acl(
            entry.privilege as u64,
            entry.subjects.as_ref().unwrap()[0],
        )),
    ]);
    let r = request(
        &mut t.w,
        0,
        s,
        Request::Write(vec![weft_im::AttributeData {
            data_version: None,
            path: weft_im::AttributePath::new(0, 0x001F, 0),
            data: list,
        }]),
    );
    assert!(
        matches!(&r, Reply::Write(st) if st.iter().all(|x| *x == weft_im::Status::SUCCESS)),
        "{r:?}"
    );

    // The NOC for the controller carries the group's CAT, issued by an
    // administrator.
    let cats = jf::controller_cats(&[&g]);
    assert_eq!(cats, vec![Cat::new(0x0010, 2).unwrap()]);
    let anchor_noc = t.w.admins[0].credentials().certificates().2.to_vec();
    let key = KeyPair::generate(&mut Drbg::new(b"ctl"));
    let mut d = Drbg::new(b"issue");
    let pk = key.public_key().to_uncompressed();
    let a = t.w.admins[0].authority();
    a.allocate_node_id(ANCHOR_FABRIC, Some(0x0C01), &mut d)
        .unwrap();
    let chain =
        jf::issue_as_administrator(a, &anchor_noc, ANCHOR_FABRIC, 0x0C01, &pk, &cats, &mut d)
            .unwrap();
    assert!(
        MatterCert::decode(&chain.noc)
            .unwrap()
            .subject
            .cats()
            .contains(&cats[0].0)
    );
    // A controller whose own NOC lacks the Administrator CAT issues none.
    let plain = beside(&mut t.w, b"plain", vec![]);
    let plain_noc = plain.credentials().certificates().2.to_vec();
    let a = t.w.admins[0].authority();
    a.allocate_node_id(ANCHOR_FABRIC, Some(0x0C02), &mut d)
        .unwrap();
    assert_eq!(
        jf::issue_as_administrator(a, &plain_noc, ANCHOR_FABRIC, 0x0C02, &pk, &cats, &mut d)
            .unwrap_err(),
        JcmFailure::NotAdministrator
    );

    // The Anchor CAT only comes from an Anchor ICAC: the anchor's authority
    // issues it, an authority with an ordinary ICAC does not.
    let a = t.w.admins[0].authority();
    a.allocate_node_id(ANCHOR_FABRIC, Some(0x0C03), &mut d)
        .unwrap();
    let anchor = [anchor_cat(1), admin_cat(1)];
    jf::issue_as_administrator(a, &anchor_noc, ANCHOR_FABRIC, 0x0C03, &pk, &anchor, &mut d)
        .unwrap();
    let mut ordinary = Authority::new(0xCACA_0001, Some(0xCACA_0002), validity(), &mut d).unwrap();
    let fid = ordinary.new_fabric(None, &mut d).unwrap();
    ordinary
        .allocate_node_id(fid, Some(0x0C04), &mut d)
        .unwrap();
    assert_eq!(
        jf::issue_as_administrator(&ordinary, &anchor_noc, fid, 0x0C04, &pk, &anchor, &mut d)
            .unwrap_err(),
        JcmFailure::NotAnchor
    );

    // With the group's CAT the controller operates the node; without it,
    // it does not.
    for (cats, allowed) in [(cats.clone(), true), (Vec::new(), false)] {
        let c = beside(&mut t.w, b"controller", cats);
        let i = t.w.admins.len();
        t.w.admins.push(c);
        t.w.events.push(Vec::new());
        let s = connect(&mut t.w, i, device);
        let r = request(
            &mut t.w,
            i,
            s,
            Request::Read(vec![weft_im::AttributePath::new(0, 0x0028, 2)]),
        );
        let Reply::Read(r) = r else { panic!("{r:?}") };
        let ok = matches!(&r[..], [weft_im::AttributeReport::Data(_)]);
        assert_eq!(ok, allowed, "{r:?}");
    }
}

/// Moving nodes from Fabric B to the Joint Fabric keeps both Datastores in
/// step: each node leaves Fabric B's Datastore (with its access) and
/// enters the Joint Fabric's, held by Ecosystem A's anchor, as pending,
/// then committed by a refresh once its commissioning there completed.
// req: CORE-12.2.5-045
#[test]
fn moving_nodes_updates_both_datastores() {
    let mut t = on_anchor_fabric(
        Some(Role::AnchorDatastore),
        vec![anchor_cat(1), admin_cat(1)],
    );
    let now = t.w.now;
    let icac = t.w.admins[0].authority().icac().unwrap();
    let rcac = t.w.admins[0].authority().rcac();
    let (fa, a_node) = (t.fa, t.node);
    t.w.node
        .joint_fabric_datastore(now, |d| {
            d.form(fa, formation(a_node, icac.clone(), rcac.clone()))
        })
        .unwrap()
        .unwrap()
        .unwrap();
    // Fabric B's own Datastore, with the node to move.
    let (old, new) = (0x0000_0000_0000_0B07, 0x0000_0000_0000_0A07);
    let mut b_dev = datastore_node(Role::AnchorDatastore);
    let own = b_dev
        .joint_fabric_datastore(now, |d| {
            d.form(1, formation(0xB0, icac.clone(), rcac.clone()))
                .unwrap();
            d.command(
                1,
                jfds::cmd::ADD_PENDING_NODE,
                &jfds::client::add_pending_node(old, "Lamp"),
            )
            .unwrap();
            View::decode(|a| d.read(1, a).ok()).unwrap()
        })
        .unwrap()
        .unwrap();
    assert!(own.nodes.iter().any(|n| n.node == old));

    let cmds = jf::move_nodes(&own, &[(old, new, "Lamp".into())]);
    assert!(cmds.iter().any(|(w, _)| *w == jf::Datastore::Own));
    assert!(cmds.iter().any(|(w, _)| *w == jf::Datastore::Joint));
    // B's administrator holds the Administrator CAT on the Joint Fabric.
    let b = beside(&mut t.w, b"admin b", vec![admin_cat(1)]);
    t.w.admins.push(b);
    t.w.events.push(Vec::new());
    let s = connect(&mut t.w, 1, a_node);
    for (which, c) in &cmds {
        match which {
            jf::Datastore::Own => {
                b_dev
                    .joint_fabric_datastore(now, |d| d.command(1, c.0, &c.1))
                    .unwrap()
                    .unwrap()
                    .unwrap();
            }
            jf::Datastore::Joint => {
                let r = request(&mut t.w, 1, s, jf::datastore_request(c));
                assert!(
                    matches!(r, Reply::Invoke(Some(weft_im::InvokeResponse::Status(ref x))) if x.status.status == weft_im::Status::SUCCESS),
                    "{r:?}"
                );
            }
        }
    }
    let gone = b_dev
        .joint_fabric_datastore(now, |d| View::decode(|a| d.read(1, a).ok()).unwrap().nodes)
        .unwrap()
        .unwrap();
    assert!(gone.iter().all(|n| n.node != old));
    let joint = |w: &mut World| {
        let now = w.now;
        w.node
            .joint_fabric_datastore(now, |d| View::decode(|a| d.read(fa, a).ok()).unwrap())
            .unwrap()
            .unwrap()
    };
    let v = joint(&mut t.w);
    let n = v.nodes.iter().find(|n| n.node == new).unwrap();
    assert_eq!(n.status.state, DatastoreState::Pending);
    // Once the node is on the Joint Fabric, the refresh.
    let (which, c) = jf::moved(new, true);
    assert_eq!(which, jf::Datastore::Joint);
    assert_eq!(c.0, jfds::cmd::REFRESH_NODE);
    let r = request(&mut t.w, 1, s, jf::datastore_request(&c));
    assert!(matches!(r, Reply::Invoke(Some(_))), "{r:?}");
}

/// Revocation reaching a node of the Joint Fabric (12.2.7 steps 4 and 5,
/// 12.2.4.1): the anchor holds a new NOC at the raised Administrator CAT
/// version, an administrator that stays gets one by UpdateNOC over CASE,
/// and the node's ACL is rewritten to the new version, after which a
/// holder of the old version no longer administers the node while the
/// anchor still does.
// req: CORE-12.2.4.1-008, CORE-12.2.7-006, CORE-12.2.7-007
#[test]
fn revocation_reaches_the_nodes() {
    let mut t = on_anchor_fabric(None, vec![admin_cat(1)]);
    let anchor = t.w.admins[0].node_id();
    let (staying, outgoing) = (t.node, 0x0000_0000_0000_0E07);
    let mut v = view(1, 1, DatastoreState::Committed);
    v.anchor_node = anchor;
    v.admins = vec![
        admin_entry(anchor, "Anchor"),
        admin_entry(staying, "Staying"),
        admin_entry(outgoing, "Outgoing"),
    ];
    let consent = jf::removal_prompt(&v, outgoing).unwrap().accept();
    let plan = jf::remove_administrator(&consent, &v, outgoing, 3, anchor).unwrap();

    // Step 4: the anchor's own NOC at the new version, from its Anchor
    // ICAC.
    assert_eq!(plan.own_cats, vec![anchor_cat(1), admin_cat(2)]);
    let me = beside(&mut t.w, b"anchor at v2", plan.own_cats.clone());
    {
        let (_, icac, noc) = me.credentials().certificates();
        let noc = MatterCert::decode(noc).unwrap();
        assert_eq!(
            noc.subject.cats(),
            plan.own_cats.iter().map(|c| c.0).collect::<Vec<_>>()
        );
        assert!(node_jf::is_anchor_icac(
            &MatterCert::decode(icac.unwrap()).unwrap()
        ));
    }
    t.w.admins.push(me);
    t.w.events.push(Vec::new());
    // Someone still holding the old version.
    let old = beside(&mut t.w, b"old version", vec![admin_cat(1)]);
    t.w.admins.push(old);
    t.w.events.push(Vec::new());

    // Step 5: the administrator that stays, over CASE with the anchor.
    assert_eq!(plan.readmit.len(), 1);
    let r = &plan.readmit[0];
    assert_eq!((r.node, r.add_root.is_none()), (staying, true));
    let s = connect(&mut t.w, 1, staying);
    let mut up = jf::NocUpdate::new(r, ANCHOR_FABRIC);
    assert!(!up.on_new_fabric());
    let mut next = Some(up.start());
    let mut d = Drbg::new(b"readmit");
    let mut sent = Vec::new();
    while let Some(q) = next.take() {
        if let Request::Invoke {
            cluster, command, ..
        } = &q
        {
            sent.push((*cluster, *command));
        }
        let reply = request(&mut t.w, 1, s, q);
        next = up.next(&reply, t.w.admins[1].authority(), &mut d).unwrap();
    }
    assert_eq!(
        sent,
        vec![
            (0x0030, 0x00),
            (0x003E, 0x04),
            (0x003E, 0x07),
            (0x0030, 0x04)
        ]
    );
    {
        let core = t.w.node.core();
        let f = core.fabrics.get(t.fa).unwrap();
        assert_eq!(
            MatterCert::decode(&f.noc).unwrap().subject.cats(),
            vec![admin_cat(2).0]
        );
    }

    // 12.2.4.1: the node's ACL moves to the new version.
    let acl_read = || Request::Read(vec![weft_im::AttributePath::new(0, 0x001F, 0)]);
    let administers = |w: &mut World, i: usize| {
        let s = connect(w, i, staying);
        let Reply::Read(r) = request(w, i, s, acl_read()) else {
            panic!()
        };
        matches!(&r[..], [weft_im::AttributeReport::Data(_)])
    };
    assert!(administers(&mut t.w, 2), "before the rewrite");
    let Reply::Read(acl) = request(&mut t.w, 1, s, acl_read()) else {
        panic!()
    };
    let write = jf::revoke_in_acl(&acl, 2)
        .unwrap()
        .expect("an older version");
    let r = request(&mut t.w, 1, s, write);
    assert!(
        matches!(&r, Reply::Write(st) if st.iter().all(|x| *x == weft_im::Status::SUCCESS)),
        "{r:?}"
    );
    let Reply::Read(acl) = request(&mut t.w, 1, s, acl_read()) else {
        panic!()
    };
    assert_eq!(jf::revoke_in_acl(&acl, 2).unwrap(), None);
    assert!(!administers(&mut t.w, 2), "the old version is revoked");
    assert!(administers(&mut t.w, 1), "the new version administers");
}
