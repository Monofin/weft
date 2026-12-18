//! The Access Control cluster (9.10).

use weft_im::Status;
use weft_im::acl::*;
use weft_im::clusters::access_control::*;
use weft_im::model::cluster::{ClusterInstance, InstanceConfig, Privilege, global};
use weft_im::model::event::Timestamp;
use weft_im::model::fabric::FABRIC_INDEX_TAG;
use weft_tlv::{Element, Tag, Value};

const ADMIN1: u64 = 0x0000_0000_AAAA_0001;
const ADMIN2: u64 = 0x0000_0000_AAAA_0002;

fn isd1() -> SubjectDescriptor {
    SubjectDescriptor::case(ADMIN1, &[], 1, None)
}

fn isd2() -> SubjectDescriptor {
    SubjectDescriptor::case(ADMIN2, &[], 2, None)
}

fn access(isd: &SubjectDescriptor, filtered: bool) -> Access<'_> {
    Access {
        isd,
        fabric_filtered: filtered,
        now: Timestamp::System(5),
    }
}

fn admin_entry(node: u64) -> Value {
    let e = Entry {
        fabric_index: 9,
        privilege: Privilege::Administer,
        auth_mode: AuthMode::Case,
        subjects: vec![node],
        targets: vec![],
        auxiliary: None,
    };
    entry_to_value(&e)
}

fn view_all() -> Value {
    let e = Entry {
        fabric_index: 9,
        privilege: Privilege::View,
        auth_mode: AuthMode::Case,
        subjects: vec![],
        targets: vec![],
        auxiliary: None,
    };
    entry_to_value(&e)
}

fn field(v: &Value, tag: Tag) -> Option<&Value> {
    let Value::Structure(m) = v else {
        panic!("not a struct: {v:?}")
    };
    m.iter().find(|e| e.tag == tag).map(|e| &e.value)
}

fn items(v: &Value) -> Vec<Value> {
    let Value::Array(a) = v else { panic!() };
    a.iter().map(|e| e.value.clone()).collect()
}

fn cluster() -> AccessControlCluster {
    AccessControlCluster::new(
        Limits::MINIMUM,
        feature::EXTENSION | feature::MANAGED_DEVICE | feature::AUXILIARY,
    )
}

// req: CORE-9.10-001, CORE-9.10.1-001, CORE-9.10.4-001, CORE-9.10.5.7-001, CORE-9.10.5.10-001, CORE-9.10.5.11-001, CORE-9.10.5.9-001, CORE-9.10.8.2-001
#[test]
fn definition_is_well_formed() {
    assert_eq!(DEF.check(), Vec::<String>::new());
    assert_eq!(DEF.revision, 3);
    let i = ClusterInstance::new(&DEF, &InstanceConfig::default(), 0).unwrap();
    assert_eq!(i.global(global::FEATURE_MAP), Some(Value::Unsigned(0)));
    assert!(
        i.has_attribute(attr::ACL)
            && !i.has_attribute(attr::EXTENSION)
            && !i.has_attribute(attr::ARL)
    );
    let i = ClusterInstance::new(
        &DEF,
        &InstanceConfig {
            feature_map: 0b111,
            ..Default::default()
        },
        0,
    )
    .unwrap();
    assert!(i.has_attribute(attr::AUXILIARY_ACL) && i.accepts(cmd::REVIEW_FABRIC_RESTRICTIONS));
    assert_eq!(
        i.generated_commands,
        vec![cmd::REVIEW_FABRIC_RESTRICTIONS_RESPONSE]
    );
    // Administer to read and write the ACL (CORE-9.10.5.7-004).
    let a = DEF.attribute(attr::ACL).unwrap();
    assert_eq!(
        (a.read, a.write),
        (Some(Privilege::Administer), Some(Privilege::Administer))
    );
    // "RW A F": fabric-scoped, not fabric-sensitive (9.10.6); its entries'
    // fields are (9.10.5.7), so an unfiltered read shows other fabrics'
    // entries as FabricIndex alone.
    assert!(a.fabric_scoped && !a.fabric_sensitive);
}

// req: CORE-9.10.5.7-004, CORE-9.10.6.5-001, CORE-9.10.6.6-001, CORE-9.10.6.7-001, CORE-9.10.6.5-002, CORE-9.10.6.6-002, CORE-9.10.6.7-002, CORE-9.10.6.5-003, CORE-9.10.6.6-003, CORE-9.10.6.7-003
#[test]
fn limits_are_reported() {
    // By default a node reports only the minimums.
    assert_eq!(Limits::default(), Limits::MINIMUM);
    let c = AccessControlCluster::new(
        Limits::default(),
        feature::EXTENSION | feature::MANAGED_DEVICE | feature::AUXILIARY,
    );
    let i = isd1();
    let a = access(&i, true);
    assert_eq!(c.read(&a, attr::SUBJECTS_PER_ENTRY), Ok(Value::Unsigned(4)));
    assert_eq!(c.read(&a, attr::TARGETS_PER_ENTRY), Ok(Value::Unsigned(3)));
    assert_eq!(c.read(&a, attr::ENTRIES_PER_FABRIC), Ok(Value::Unsigned(4)));
    // The limit attributes are Fixed: they never change at run time.
    assert!(
        DEF.attribute(attr::SUBJECTS_PER_ENTRY)
            .unwrap()
            .has(weft_im::model::cluster::quality::FIXED)
    );
}

// req: CORE-9.10.9.1-001, CORE-9.10.9.1-002, CORE-9.10.9.1-003, CORE-9.10.9.1-004, CORE-9.10.9.1-005, CORE-9.10.9.1-006, CORE-9.10.9.1-007, CORE-6.6.2.1.2-028
#[test]
fn acl_writes_generate_change_events() {
    let mut c = cluster();
    let i = isd1();
    let a = access(&i, true);
    let ev = c
        .replace_acl(&a, &[admin_entry(ADMIN1), view_all()])
        .unwrap();
    assert_eq!(ev.len(), 2);
    for e in &ev {
        assert_eq!(e.fabric, Some(1));
        assert_eq!(
            field(&e.data, Tag::Context(1)),
            Some(&Value::Unsigned(ADMIN1))
        );
        assert_eq!(field(&e.data, Tag::Context(2)), Some(&Value::Null));
        assert_eq!(
            field(&e.data, Tag::Context(3)),
            Some(&Value::Unsigned(ChangeType::Added as u64))
        );
    }
    // Change one, remove one.
    let ev = c.replace_acl(&a, &[admin_entry(ADMIN2)]).unwrap();
    let kinds: Vec<_> = ev
        .iter()
        .map(|e| field(&e.data, Tag::Context(3)).cloned())
        .collect();
    assert_eq!(
        kinds,
        vec![Some(Value::Unsigned(0)), Some(Value::Unsigned(2))]
    );
    let latest = field(&ev[0].data, Tag::Context(4)).unwrap();
    assert_eq!(field(latest, FABRIC_INDEX_TAG), Some(&Value::Unsigned(1)));
    // Unchanged entries generate nothing.
    assert!(
        c.replace_acl(&a, &[admin_entry(ADMIN2)])
            .unwrap()
            .is_empty()
    );
    // Over PASE the passcode ID is set instead.
    let p = SubjectDescriptor::pase(1);
    let ev = c.append_acl(&access(&p, true), &view_all()).unwrap();
    assert_eq!(field(&ev[0].data, Tag::Context(1)), Some(&Value::Null));
    assert_eq!(
        field(&ev[0].data, Tag::Context(2)),
        Some(&Value::Unsigned(0))
    );
}

// req: CORE-9.10.6.3-001, CORE-9.10.7-003, CORE-9.10.7-001
#[test]
fn bad_writes_change_nothing() {
    let mut c = cluster();
    let i = isd1();
    let a = access(&i, true);
    c.replace_acl(&a, &[admin_entry(ADMIN1)]).unwrap();
    let pase_entry = {
        let mut v = view_all();
        if let Value::Structure(m) = &mut v {
            m.iter_mut()
                .find(|e| e.tag == Tag::Context(2))
                .unwrap()
                .value = Value::Unsigned(1);
        }
        v
    };
    assert_eq!(
        c.replace_acl(&a, &[view_all(), pase_entry]),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(c.state.acl.len(), 1);
    // A fifth entry exceeds AccessControlEntriesPerFabric.
    let five = vec![view_all(); 5];
    assert_eq!(c.replace_acl(&a, &five), Err(Status::RESOURCE_EXHAUSTED));
    for _ in 0..3 {
        c.append_acl(&a, &view_all()).unwrap();
    }
    assert_eq!(
        c.append_acl(&a, &view_all()),
        Err(Status::RESOURCE_EXHAUSTED)
    );
    assert_eq!(c.state.acl.len(), 4);
    // Invalid privilege value.
    let mut bad = view_all();
    if let Value::Structure(m) = &mut bad {
        m[0].value = Value::Unsigned(9);
    }
    c.replace_acl(&a, &[]).unwrap();
    assert_eq!(c.append_acl(&a, &bad), Err(Status::CONSTRAINT_ERROR));
}

// req: CORE-6.6.4-001, CORE-9.10.6.2-001
#[test]
fn acl_changes_take_effect_immediately() {
    struct N;
    impl Topology for N {
        fn endpoint_has_device_type(&self, _: u16, _: u32) -> bool {
            false
        }
        fn restrictable(&self, _: u16, _: u32) -> bool {
            false
        }
    }
    let mut c = cluster();
    let i = isd1();
    let a = access(&i, true);
    c.replace_acl(&a, &[admin_entry(ADMIN1)]).unwrap();
    assert!(
        c.state
            .granted(&N, &i, 1, 6)
            .contains(Privilege::Administer)
    );
    // Limit the entry to endpoint 2: endpoint 1 loses access at once.
    let mut limited = admin_entry(ADMIN1);
    if let Value::Structure(m) = &mut limited {
        m.iter_mut()
            .find(|e| e.tag == Tag::Context(4))
            .unwrap()
            .value = Value::Array(vec![Element::anonymous(Value::Structure(vec![
            Element::new(Tag::Context(0), Value::Null),
            Element::new(Tag::Context(1), Value::Unsigned(2)),
            Element::new(Tag::Context(2), Value::Null),
        ]))]);
    }
    c.replace_acl(&a, &[limited]).unwrap();
    assert!(c.state.granted(&N, &i, 1, 6).is_empty());
    assert!(
        c.state
            .granted(&N, &i, 2, 6)
            .contains(Privilege::Administer)
    );
}

// req: CORE-7.19.1.8-014, CORE-7.19.1.9-017, CORE-7.13.6-004
#[test]
fn acl_reads_are_fabric_scoped() {
    let mut c = cluster();
    let (i1, i2) = (isd1(), isd2());
    c.replace_acl(&access(&i1, true), &[admin_entry(ADMIN1)])
        .unwrap();
    c.replace_acl(&access(&i2, true), &[admin_entry(ADMIN2), view_all()])
        .unwrap();
    let mine = items(&c.read(&access(&i1, true), attr::ACL).unwrap());
    assert_eq!(mine.len(), 1);
    assert_eq!(field(&mine[0], Tag::Context(1)), Some(&Value::Unsigned(5)));
    // Unfiltered: all three, with fabric 2's sensitive fields omitted.
    let all = items(&c.read(&access(&i1, false), attr::ACL).unwrap());
    assert_eq!(all.len(), 3);
    assert_eq!(field(&all[1], Tag::Context(1)), None);
    assert_eq!(field(&all[1], FABRIC_INDEX_TAG), Some(&Value::Unsigned(2)));
    // Writes need an accessing fabric.
    let none = SubjectDescriptor::pase(0);
    assert_eq!(
        c.replace_acl(&access(&none, true), &[]),
        Err(Status::UNSUPPORTED_ACCESS)
    );
    // Removing a fabric drops its entries.
    c.remove_fabric(2);
    assert_eq!(c.state.acl.len(), 1);
}

fn extension(data: Vec<u8>) -> Value {
    Value::Structure(vec![Element::new(Tag::Context(1), Value::Bytes(data))])
}

fn ext_tlv() -> Vec<u8> {
    Element::anonymous(Value::List(vec![Element::new(
        Tag::FullyQualified {
            vendor_id: 0xFFF1,
            profile: 0xDEED,
            tag: 1,
        },
        Value::Unsigned(7),
    )]))
    .encode()
    .unwrap()
}

// req: CORE-9.10.5.8-001, CORE-9.10.6.4-001, CORE-9.10.9.2-001, CORE-9.10.9.2-002, CORE-9.10.9.2-003, CORE-9.10.9.2-004, CORE-9.10.9.2-005, CORE-9.10.9.2-006, CORE-9.10.9.2-007, CORE-6.6.2.1.2-025
#[test]
fn extensions_one_per_fabric_valid_tlv() {
    let mut c = cluster();
    let i = isd1();
    let a = access(&i, true);
    assert!(valid_extension_data(&ext_tlv()));
    assert!(!valid_extension_data(&[0x15, 0x18]));
    assert!(!valid_extension_data(&[0xFF]));
    let ctx_tagged = Element::anonymous(Value::List(vec![Element::new(
        Tag::Context(1),
        Value::Unsigned(7),
    )]))
    .encode()
    .unwrap();
    assert!(!valid_extension_data(&ctx_tagged));
    let ev = c.append_extension(&a, &extension(ext_tlv())).unwrap();
    assert_eq!(
        field(&ev[0].data, Tag::Context(3)),
        Some(&Value::Unsigned(1))
    );
    assert_eq!(
        c.append_extension(&a, &extension(ext_tlv())),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        c.replace_extensions(&a, &[extension(ext_tlv()), extension(ext_tlv())]),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        c.replace_extensions(&a, &[extension(vec![0x15, 0x18])]),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        c.replace_extensions(&a, &[extension(vec![0; 129])]),
        Err(Status::CONSTRAINT_ERROR)
    );
    // Read back verbatim.
    let read = items(&c.read(&a, attr::EXTENSION).unwrap());
    assert_eq!(
        field(&read[0], Tag::Context(1)),
        Some(&Value::Bytes(ext_tlv()))
    );
    let ev = c.replace_extensions(&a, &[]).unwrap();
    assert_eq!(
        field(&ev[0].data, Tag::Context(3)),
        Some(&Value::Unsigned(2))
    );
}

struct Reviewer(Vec<(u8, usize)>);
impl ManagedDevice for Reviewer {
    fn review(&mut self, fabric_index: u8, arl: &[RestrictionEntry]) -> u64 {
        self.0.push((fabric_index, arl.len()));
        0x1234
    }
}

// req: CORE-9.10.4.2-002, CORE-9.10.8.1-001, CORE-9.10.9.3-001, CORE-9.10.9.3-002, CORE-9.10.9.3-003, CORE-9.10.6.1-001, CORE-9.10.5.10-002, CORE-9.10.5.10-003, CORE-9.10.5.10-004, CORE-9.10.5.11-002, CORE-9.10.5.11-003, CORE-9.10.5.11-004, CORE-9.10.4.2-006
#[test]
fn restriction_review() {
    let mut c = cluster();
    c.managed = Some(Box::new(Reviewer(vec![])));
    let i = isd1();
    let a = access(&i, true);
    let req = Value::Structure(vec![Element::new(Tag::Context(0), Value::Array(vec![]))]);
    let resp = c.review_fabric_restrictions(&a, &req).unwrap();
    assert_eq!(
        field(&resp, Tag::Context(0)),
        Some(&Value::Unsigned(0x1234))
    );
    let ev = c
        .review_complete(
            1,
            0x1234,
            Some("Check the app"),
            Some("https://example.com/arl?vid=FFF1&MTcu=_"),
            Timestamp::System(9),
        )
        .unwrap();
    assert_eq!(
        field(&ev.data, Tag::Context(0)),
        Some(&Value::Unsigned(0x1234))
    );
    assert_eq!(ev.fabric, Some(1));
    // An empty restriction list in a request is a constraint error.
    let bad = Value::Structure(vec![Element::new(
        Tag::Context(0),
        Value::Array(vec![Element::anonymous(Value::Structure(vec![
            Element::new(Tag::Context(0), Value::Unsigned(1)),
            Element::new(Tag::Context(1), Value::Unsigned(0x453)),
            Element::new(Tag::Context(2), Value::Array(vec![])),
        ]))]),
    )]);
    assert_eq!(
        c.review_fabric_restrictions(&a, &bad),
        Err(Status::CONSTRAINT_ERROR)
    );
    // ARL set for the new fabric, read back fabric-scoped; all restrictions
    // can be removed.
    let r = RestrictionEntry {
        fabric_index: None,
        endpoint: 1,
        cluster: 0x453,
        restrictions: vec![Restriction {
            kind: RestrictionType::CommandForbidden,
            id: None,
        }],
    };
    c.set_arl(1, vec![r.clone()]);
    let arl = items(&c.read(&a, attr::ARL).unwrap());
    assert_eq!(arl.len(), 1);
    assert_eq!(field(&arl[0], FABRIC_INDEX_TAG), Some(&Value::Unsigned(1)));
    assert!(items(&c.read(&access(&isd2(), true), attr::ARL).unwrap()).is_empty());
    c.set_arl(1, vec![]);
    assert!(c.state.arl.is_empty());
    // Without MNGD the command is unsupported.
    let mut plain = AccessControlCluster::new(Limits::MINIMUM, 0);
    assert_eq!(
        plain.review_fabric_restrictions(&a, &req),
        Err(Status::UNSUPPORTED_COMMAND)
    );
    assert_eq!(
        plain.read(&a, attr::ARL),
        Err(Status::UNSUPPORTED_ATTRIBUTE)
    );
}

// req: CORE-9.10.9.3-006, CORE-9.10.9.3-016, CORE-9.10.9.3-017, CORE-9.10.9.3-018, CORE-9.10.9.3-019, CORE-9.10.9.3-020, CORE-9.10.9.3-021, CORE-9.10.9.3-022
#[test]
fn arl_request_flow_urls() {
    assert_eq!(
        check_arl_request_flow_url("https://company.domain.example/matter/arl/vFFF1p1234"),
        Ok(())
    );
    assert_eq!(
        check_arl_request_flow_url(
            "https://company.domain.example/matter/arl?vid=FFF1&pid=1234&MTcu=_"
        ),
        Ok(())
    );
    assert_eq!(
        check_arl_request_flow_url("http://company.domain.example/matter/arl/vFFF1p1234"),
        Err(UrlError::Scheme)
    );
    assert_eq!(
        check_arl_request_flow_url(
            "https://company.domain.example/matter/arl?vid=FFF1&pid=1234&MTop=_&MTza=79"
        ),
        Err(UrlError::Reserved("MTop".into()))
    );
    assert_eq!(
        check_arl_request_flow_url("https://x.example/?MTcu=abc"),
        Err(UrlError::Callback)
    );
    assert_eq!(
        check_arl_request_flow_url("https://x.example/?novalue"),
        Err(UrlError::Pair)
    );
    let long = format!("https://x.example/{}", "a".repeat(250));
    assert_eq!(check_arl_request_flow_url(&long), Err(UrlError::TooLong));
}

// req: CORE-9.10.9.3-010, CORE-9.10.9.3-023, CORE-9.10.9.3-024, CORE-9.10.9.3-025, CORE-9.10.9.3-026, CORE-9.10.9.3-027, CORE-9.10.9.3-028, CORE-9.10.9.3-029, CORE-9.10.9.3-030, CORE-9.10.9.3-031, CORE-9.10.9.3-032, CORE-9.10.9.3-033
#[test]
fn the_arl_request_flow_round_trip() {
    // The example of 9.10.9.3.7.
    let flow = "https://company.domain.example/matter/arl?vid=FFF1&pid=1234&MTcu=_";
    let cb = "https://client.domain.example/cb?token=mAsJ6_vqbr-vjDiG_w%3D%3D&MTaer=_";
    let expanded = expand_arl_request_flow_url(flow, Some(cb)).unwrap();
    assert_eq!(
        expanded,
        "https://company.domain.example/matter/arl?vid=FFF1&pid=1234&MTcu=https%3A%2F%2Fclient.domain.example%2Fcb%3Ftoken%3DmAsJ6_vqbr-vjDiG_w%253D%253D%26MTaer%3D_"
    );
    // Without a callback, or without the placeholder, it is followed as is.
    assert_eq!(expand_arl_request_flow_url(flow, None).unwrap(), flow);
    let plain = "https://company.domain.example/matter/arl/vFFF1p1234";
    assert_eq!(expand_arl_request_flow_url(plain, Some(cb)).unwrap(), plain);
    // Order and fragment are kept around the substitution.
    let ordered = "https://x.example/a?z=1&MTcu=_&a=2#frag";
    assert_eq!(
        expand_arl_request_flow_url(ordered, Some("app://cb")).unwrap(),
        "https://x.example/a?z=1&MTcu=app%3A%2F%2Fcb&a=2#frag"
    );
    // A bad flow URL or callback is not expanded.
    assert_eq!(
        expand_arl_request_flow_url("http://x.example/?MTcu=_", Some(cb)),
        Err(UrlError::Scheme)
    );
    assert_eq!(
        check_arl_callback_url("app://cb?MTaer=Success"),
        Err(UrlError::Callback)
    );
    assert_eq!(
        check_arl_callback_url("app://cb?MTxx=1"),
        Err(UrlError::Reserved("MTxx".into()))
    );
    assert_eq!(check_arl_callback_url("app://cb?a"), Err(UrlError::Pair));
    assert_eq!(check_arl_callback_url("app://cb?a=1&b=2#f"), Ok(()));
    // The manufacturer flow's answer, and the client reading it.
    let back = expand_arl_callback_url(cb, AccessExtensionResult::Success);
    assert_eq!(
        back,
        "https://client.domain.example/cb?token=mAsJ6_vqbr-vjDiG_w%3D%3D&MTaer=Success"
    );
    assert_eq!(
        arl_callback_result(&back),
        Some(AccessExtensionResult::Success)
    );
    for r in [
        AccessExtensionResult::NoChange,
        AccessExtensionResult::GeneralFailure,
        AccessExtensionResult::FlowAuthFailure,
        AccessExtensionResult::NotFound,
    ] {
        assert_eq!(
            arl_callback_result(&expand_arl_callback_url(cb, r)),
            Some(r)
        );
    }
    assert_eq!(arl_callback_result(cb), None);
    // Anything else is GeneralFailure.
    assert_eq!(
        arl_callback_result("app://cb?MTaer=Maybe"),
        Some(AccessExtensionResult::GeneralFailure)
    );
    assert_eq!(
        arl_callback_result("app://cb?MTaer=%ZZ"),
        Some(AccessExtensionResult::GeneralFailure)
    );
}

// req: CORE-9.10.6.10-002, CORE-9.10.6.10-004, CORE-9.10.6.10-005, CORE-9.10.9.4-001, CORE-9.10.9.4-002, CORE-9.10.9.4-003, CORE-9.10.9.4-004, CORE-9.10.9.4-005, CORE-9.10.5.7-020
#[test]
fn auxiliary_acl_updates() {
    let mut c = cluster();
    let e = Entry {
        fabric_index: 1,
        privilege: Privilege::Operate,
        auth_mode: AuthMode::Group,
        subjects: vec![5],
        targets: vec![],
        auxiliary: Some(AuxiliaryType::Groupcast),
    };
    let ev = c
        .set_auxiliary(1, vec![e.clone(), e.clone()], None, Timestamp::System(1))
        .unwrap();
    // One event for the batch; null admin when internal.
    assert_eq!(field(&ev.data, Tag::Context(0)), Some(&Value::Null));
    assert!(
        c.set_auxiliary(1, vec![e.clone(), e.clone()], None, Timestamp::System(1))
            .is_none()
    );
    // Auxiliary entries do not count against the ACL limit.
    let i = isd1();
    let a = access(&i, true);
    for _ in 0..4 {
        c.append_acl(&a, &view_all()).unwrap();
    }
    let aux = items(&c.read(&a, attr::AUXILIARY_ACL).unwrap());
    assert_eq!(field(&aux[0], Tag::Context(5)), Some(&Value::Unsigned(1)));
    // Removing the fabric generates no event.
    c.remove_fabric(1);
    assert!(c.state.auxiliary.is_empty());
}
