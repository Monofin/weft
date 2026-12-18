//! The Access Control Privilege Granting algorithm (6.6) and ACL entry
//! rules (9.10.5).

use weft_im::Status;
use weft_im::acl::*;
use weft_im::model::cluster::Privilege;

struct Node;

impl Topology for Node {
    fn endpoint_has_device_type(&self, endpoint: u16, device_type: u32) -> bool {
        // Endpoint 1 is an extended color light (0x010D).
        endpoint == 1 && device_type == 0x010D
    }
    fn restrictable(&self, endpoint: u16, cluster: u32) -> bool {
        endpoint == 1 && cluster == 0x0453
    }
}

fn entry(
    fabric: u8,
    privilege: Privilege,
    mode: AuthMode,
    subjects: &[u64],
    targets: &[Target],
) -> Entry {
    Entry {
        fabric_index: fabric,
        privilege,
        auth_mode: mode,
        subjects: subjects.to_vec(),
        targets: targets.to_vec(),
        auxiliary: None,
    }
}

fn ac(entries: Vec<Entry>) -> AccessControl {
    AccessControl {
        acl: entries,
        ..Default::default()
    }
}

const ADMIN: u64 = 0xAAAA_AAAA_AAAA_AAAA;

// req: CORE-6.6.2-001, CORE-6.6.2-002, CORE-6.6.6-001, CORE-6.6.6-002
#[test]
fn nothing_is_granted_without_an_entry() {
    let a = ac(vec![]);
    let isd = SubjectDescriptor::case(ADMIN, &[], 1, None);
    assert!(a.granted(&Node, &isd, 1, 6).is_empty());
    assert_eq!(
        a.check(
            &Node,
            &isd,
            Privilege::View,
            RequestType::AttributeRead,
            1,
            6,
            0
        ),
        AccessStatus::Denied
    );
    assert_eq!(
        AccessStatus::Denied.status(),
        Some(Status::UNSUPPORTED_ACCESS)
    );
    // No authentication at all.
    assert!(
        a.granted(&Node, &SubjectDescriptor::default(), 0, 0x1F)
            .is_empty()
    );
}

// req: CORE-6.6.2.1-001, CORE-6.6.6.1.3-002, CORE-9.10.5.7-013
#[test]
fn pase_commissioning_gets_implicit_administer() {
    let a = ac(vec![]);
    let isd = SubjectDescriptor::pase(0);
    assert_eq!(isd.subjects, vec![DEFAULT_COMMISSIONING_PASSCODE]);
    assert!(isd.is_commissioning);
    let g = a.granted(&Node, &isd, 0, 0x1F);
    for p in [
        Privilege::View,
        Privilege::Operate,
        Privilege::Manage,
        Privilege::Administer,
    ] {
        assert!(g.contains(p));
    }
}

// req: CORE-6.6.6.1.3-002
#[test]
fn isd_derivation() {
    let isd = SubjectDescriptor::case(0x1234, &[0xABCD_0002], 2, Some(2));
    assert!(isd.is_commissioning);
    assert_eq!(isd.subjects, vec![0x1234, 0xFFFF_FFFD_ABCD_0002]);
    assert!(!SubjectDescriptor::case(0x1234, &[], 2, Some(3)).is_commissioning);
    assert!(!SubjectDescriptor::case(0x1234, &[], 2, None).is_commissioning);
    let g = SubjectDescriptor::group(7, 1, true);
    assert_eq!(
        (g.auth_mode, g.subjects.clone(), g.fabric_index),
        (Some(AuthMode::Group), vec![7], 1)
    );
    // An unmapped group key leaves the ISD empty.
    assert_eq!(
        SubjectDescriptor::group(7, 1, false),
        SubjectDescriptor::default()
    );
}

// req: CORE-6.6.6.1.3-001, CORE-6.6.2.1.2-012
#[test]
fn subjects_match_exactly_or_by_cat_version() {
    let acl_cat = cat_subject(0xABCD_0002);
    assert_eq!(acl_cat, 0xFFFF_FFFD_ABCD_0002);
    assert!(subject_matches(0x1111, 0x1111));
    assert!(!subject_matches(0x1111, 0x2222));
    assert!(subject_matches(acl_cat, cat_subject(0xABCD_0002)));
    assert!(subject_matches(acl_cat, cat_subject(0xABCD_0003)));
    assert!(!subject_matches(acl_cat, cat_subject(0xABCD_0001)));
    assert!(!subject_matches(acl_cat, cat_subject(0x9999_9999)));
    // A Node ID never matches a CAT.
    assert!(!subject_matches(acl_cat, 0xABCD_0002));
    let a = ac(vec![entry(
        1,
        Privilege::Operate,
        AuthMode::Case,
        &[0x1111_1111_1111_1111, acl_cat],
        &[],
    )]);
    assert!(
        a.granted(
            &Node,
            &SubjectDescriptor::case(0x6666, &[0xABCD_0002], 1, None),
            1,
            6
        )
        .contains(Privilege::Operate)
    );
    assert!(
        a.granted(
            &Node,
            &SubjectDescriptor::case(0x3333, &[0xABCD_0001], 1, None),
            1,
            6
        )
        .is_empty()
    );
}

// req: CORE-6.6.2.1.2-013, CORE-6.6.2.1.2-014, CORE-6.6.2.1.2-015, CORE-9.10.5.7-019
#[test]
fn wildcards_and_targets() {
    let a = ac(vec![
        entry(1, Privilege::View, AuthMode::Case, &[], &[]),
        entry(
            1,
            Privilege::Manage,
            AuthMode::Group,
            &[1],
            &[
                Target {
                    endpoint: Some(3),
                    cluster: Some(0x0202),
                    device_type: None,
                },
                Target {
                    cluster: Some(0x0101),
                    ..Default::default()
                },
            ],
        ),
        entry(
            1,
            Privilege::Operate,
            AuthMode::Case,
            &[0x1111],
            &[Target {
                device_type: Some(0x010D),
                ..Default::default()
            }],
        ),
    ]);
    let anyone = SubjectDescriptor::case(0x9999, &[], 1, None);
    assert!(
        a.granted(&Node, &anyone, 5, 0x1234)
            .contains(Privilege::View)
    );
    assert!(
        !a.granted(&Node, &anyone, 5, 0x1234)
            .contains(Privilege::Operate)
    );
    let g1 = SubjectDescriptor::group(1, 1, true);
    assert!(a.granted(&Node, &g1, 3, 0x0202).contains(Privilege::Manage));
    assert!(a.granted(&Node, &g1, 9, 0x0101).contains(Privilege::Manage));
    assert!(a.granted(&Node, &g1, 1, 0x0202).is_empty());
    assert!(
        a.granted(&Node, &SubjectDescriptor::group(2, 1, true), 3, 0x0202)
            .is_empty()
    );
    let n = SubjectDescriptor::case(0x1111, &[], 1, None);
    assert!(a.granted(&Node, &n, 1, 0x0300).contains(Privilege::Operate));
    assert!(!a.granted(&Node, &n, 2, 0x0300).contains(Privilege::Operate));
}

// req: CORE-9.10.5.7-017, CORE-9.10.5.7-018
#[test]
fn group_wildcard_skips_the_root_endpoint_with_auxiliary() {
    let mut a = ac(vec![entry(
        1,
        Privilege::Operate,
        AuthMode::Group,
        &[],
        &[],
    )]);
    let g = SubjectDescriptor::group(5, 1, true);
    assert!(a.granted(&Node, &g, 0, 6).contains(Privilege::Operate));
    a.auxiliary_feature = true;
    assert!(a.granted(&Node, &g, 0, 6).is_empty());
    assert!(a.granted(&Node, &g, 1, 6).contains(Privilege::Operate));
}

// req: CORE-9.10.5.7-002, CORE-9.10.5.7-003
#[test]
fn higher_privileges_subsume_lower_ones() {
    let mut g = Granted::default();
    g.add(Privilege::Manage);
    assert!(
        g.contains(Privilege::View)
            && g.contains(Privilege::Operate)
            && g.contains(Privilege::Manage)
    );
    assert!(!g.contains(Privilege::Administer) && !g.contains(Privilege::ProxyView));
    let mut g = Granted::default();
    g.add(Privilege::Operate);
    assert!(g.contains(Privilege::View) && !g.contains(Privilege::Manage));
}

// req: CORE-6.6.6-001, CORE-9.10.5.7-006
#[test]
fn entries_of_other_fabrics_and_modes_do_not_apply() {
    let a = ac(vec![
        entry(2, Privilege::Administer, AuthMode::Case, &[ADMIN], &[]),
        entry(0, Privilege::Administer, AuthMode::Case, &[ADMIN], &[]),
        entry(1, Privilege::Operate, AuthMode::Group, &[0xAAAA], &[]),
    ]);
    assert!(
        a.granted(
            &Node,
            &SubjectDescriptor::case(ADMIN, &[], 1, None),
            0,
            0x1F
        )
        .is_empty()
    );
    assert!(
        a.granted(
            &Node,
            &SubjectDescriptor::case(ADMIN, &[], 2, None),
            0,
            0x1F
        )
        .contains(Privilege::Administer)
    );
    // The Group entry needs a group-authenticated message: the same
    // subject value over CASE gets nothing from it.
    assert!(
        a.granted(&Node, &SubjectDescriptor::case(0xAAAA, &[], 1, None), 1, 6)
            .is_empty()
    );
    assert!(
        a.granted(&Node, &SubjectDescriptor::group(0xAAAA, 1, true), 1, 6)
            .contains(Privilege::Operate)
    );
}

// req: CORE-9.10.6.10-001
#[test]
fn auxiliary_entries_grant_too() {
    let mut a = ac(vec![]);
    a.auxiliary.push(Entry {
        auxiliary: Some(AuxiliaryType::Groupcast),
        ..entry(1, Privilege::Operate, AuthMode::Group, &[3], &[])
    });
    assert!(
        a.granted(&Node, &SubjectDescriptor::group(3, 1, true), 1, 6)
            .contains(Privilege::Operate)
    );
}

fn arl_entry(fabric: Option<u8>, restrictions: &[Restriction]) -> RestrictionEntry {
    RestrictionEntry {
        fabric_index: fabric,
        endpoint: 1,
        cluster: 0x0453,
        restrictions: restrictions.to_vec(),
    }
}

// req: CORE-9.10.4.2-001, CORE-9.10.6.9-001, CORE-9.10.6.9-002, CORE-9.10.6.9-003, CORE-9.10.5.9-003, CORE-9.10.5.9-004, CORE-9.10.5.9-005, CORE-9.10.5.9-006, CORE-9.10.5.9-002
#[test]
fn the_arl_restricts_granted_access() {
    let mut a = ac(vec![entry(1, Privilege::Operate, AuthMode::Case, &[], &[])]);
    a.arl.push(arl_entry(
        Some(1),
        &[
            Restriction {
                kind: RestrictionType::AttributeAccessForbidden,
                id: Some(0),
            },
            Restriction {
                kind: RestrictionType::AttributeWriteForbidden,
                id: Some(1),
            },
            Restriction {
                kind: RestrictionType::CommandForbidden,
                id: None,
            },
            Restriction {
                kind: RestrictionType::EventForbidden,
                id: Some(2),
            },
        ],
    ));
    let isd = SubjectDescriptor::case(0x10, &[], 1, None);
    let c = |p, r, el| a.check(&Node, &isd, p, r, 1, 0x0453, el);
    assert_eq!(
        c(Privilege::View, RequestType::AttributeRead, 0),
        AccessStatus::Restricted
    );
    assert_eq!(
        c(Privilege::Operate, RequestType::AttributeWrite, 0),
        AccessStatus::Restricted
    );
    assert_eq!(
        c(Privilege::View, RequestType::AttributeRead, 1),
        AccessStatus::Granted
    );
    assert_eq!(
        c(Privilege::Operate, RequestType::AttributeWrite, 1),
        AccessStatus::Restricted
    );
    assert_eq!(
        c(Privilege::Operate, RequestType::CommandInvoke, 9),
        AccessStatus::Restricted
    );
    assert_eq!(
        c(Privilege::View, RequestType::EventRead, 2),
        AccessStatus::Restricted
    );
    assert_eq!(
        c(Privilege::View, RequestType::EventRead, 3),
        AccessStatus::Granted
    );
    assert_eq!(
        AccessStatus::Restricted.status(),
        Some(Status::ACCESS_RESTRICTED)
    );
    // Denied takes precedence over restricted.
    assert_eq!(
        c(Privilege::Manage, RequestType::CommandInvoke, 9),
        AccessStatus::Denied
    );
    // Another fabric's ARL does not apply.
    let a2 = AccessControl {
        arl: vec![arl_entry(
            Some(2),
            &[Restriction {
                kind: RestrictionType::CommandForbidden,
                id: None,
            }],
        )],
        ..a.clone()
    };
    assert_eq!(
        a2.check(
            &Node,
            &isd,
            Privilege::Operate,
            RequestType::CommandInvoke,
            1,
            0x0453,
            0
        ),
        AccessStatus::Granted
    );
}

// req: CORE-9.10.6.8-001, CORE-9.10.6.8-002, CORE-9.10.6.8-003
#[test]
fn the_commissioning_arl_applies_while_commissioning() {
    let mut a = ac(vec![entry(
        1,
        Privilege::Administer,
        AuthMode::Case,
        &[ADMIN],
        &[],
    )]);
    a.commissioning_arl.push(arl_entry(
        None,
        &[Restriction {
            kind: RestrictionType::CommandForbidden,
            id: None,
        }],
    ));
    let pase = SubjectDescriptor::pase(0);
    assert_eq!(
        a.check(
            &Node,
            &pase,
            Privilege::Operate,
            RequestType::CommandInvoke,
            1,
            0x0453,
            0
        ),
        AccessStatus::Restricted
    );
    let case_commissioning = SubjectDescriptor::case(ADMIN, &[], 1, Some(1));
    assert_eq!(
        a.check(
            &Node,
            &case_commissioning,
            Privilege::Operate,
            RequestType::CommandInvoke,
            1,
            0x0453,
            0
        ),
        AccessStatus::Restricted
    );
    let operational = SubjectDescriptor::case(ADMIN, &[], 1, None);
    assert_eq!(
        a.check(
            &Node,
            &operational,
            Privilege::Operate,
            RequestType::CommandInvoke,
            1,
            0x0453,
            0
        ),
        AccessStatus::Granted
    );
}

// req: CORE-9.10.4.2-007, CORE-9.10.4.2-008, CORE-9.10.4.2-009, CORE-6.6.5-001, CORE-6.6.5-002
#[test]
fn some_elements_are_never_restricted() {
    let wild = [
        Restriction {
            kind: RestrictionType::AttributeAccessForbidden,
            id: None,
        },
        Restriction {
            kind: RestrictionType::CommandForbidden,
            id: None,
        },
    ];
    for cluster in NEVER_RESTRICTED.into_iter().chain([0x0006]) {
        let mut a = ac(vec![entry(1, Privilege::Operate, AuthMode::Case, &[], &[])]);
        a.arl.push(RestrictionEntry {
            cluster,
            ..arl_entry(Some(1), &wild)
        });
        let isd = SubjectDescriptor::case(0x10, &[], 1, None);
        assert_eq!(
            a.check(
                &Node,
                &isd,
                Privilege::Operate,
                RequestType::CommandInvoke,
                1,
                cluster,
                0
            ),
            AccessStatus::Granted
        );
    }
    // Global attributes and the root endpoint.
    let mut a = ac(vec![entry(1, Privilege::Operate, AuthMode::Case, &[], &[])]);
    a.arl.push(arl_entry(Some(1), &wild));
    a.arl.push(RestrictionEntry {
        endpoint: 0,
        ..arl_entry(Some(1), &wild)
    });
    let isd = SubjectDescriptor::case(0x10, &[], 1, None);
    assert_eq!(
        a.check(
            &Node,
            &isd,
            Privilege::View,
            RequestType::AttributeRead,
            1,
            0x0453,
            0xFFFD
        ),
        AccessStatus::Granted
    );
    assert_eq!(
        a.check(
            &Node,
            &isd,
            Privilege::View,
            RequestType::AttributeRead,
            1,
            0x0453,
            0x0000
        ),
        AccessStatus::Restricted
    );
    assert_eq!(
        a.check(
            &Node,
            &isd,
            Privilege::View,
            RequestType::AttributeRead,
            0,
            0x0453,
            0x0000
        ),
        AccessStatus::Granted
    );
}

// req: CORE-9.10.5.7-005, CORE-9.10.5.7-011, CORE-9.10.5.7-012, CORE-6.6.2.1-002, CORE-6.6.2.1.2-029, CORE-6.6.2.1.2-030, CORE-9.10.6.3-002, CORE-9.10.5.7-021
#[test]
fn invalid_entries_are_constraint_errors() {
    let l = Limits::MINIMUM;
    assert_eq!(
        validate_entry(
            &entry(1, Privilege::Administer, AuthMode::Case, &[ADMIN], &[]),
            &l
        ),
        Ok(())
    );
    assert_eq!(
        validate_entry(&entry(1, Privilege::View, AuthMode::Pase, &[0], &[]), &l),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        validate_entry(
            &entry(1, Privilege::Administer, AuthMode::Group, &[1], &[]),
            &l
        ),
        Err(Status::CONSTRAINT_ERROR)
    );
    let aux = Entry {
        auxiliary: Some(AuxiliaryType::System),
        ..entry(1, Privilege::View, AuthMode::Case, &[], &[])
    };
    assert_eq!(validate_entry(&aux, &l), Err(Status::CONSTRAINT_ERROR));
}

// req: CORE-9.10.5.7-009, CORE-9.10.5.7-010, CORE-6.6.2.1.2-010, CORE-9.10.5.7-007
#[test]
fn subjects_follow_their_auth_mode() {
    let l = Limits::MINIMUM;
    let case = |s: u64| validate_entry(&entry(1, Privilege::View, AuthMode::Case, &[s], &[]), &l);
    assert_eq!(case(0x0000_0000_1111_1111), Ok(()));
    assert_eq!(case(0xFFFF_FFFD_ABCD_0002), Ok(()));
    // CAT version 0 is invalid.
    assert_eq!(case(0xFFFF_FFFD_ABCD_0000), Err(Status::CONSTRAINT_ERROR));
    // Not an operational Node ID.
    assert_eq!(case(0), Err(Status::CONSTRAINT_ERROR));
    assert_eq!(case(0xFFFF_FFFF_FFFF_0001), Err(Status::CONSTRAINT_ERROR));
    let group = |s: u64| validate_entry(&entry(1, Privilege::View, AuthMode::Group, &[s], &[]), &l);
    assert_eq!(group(0x1111), Ok(()));
    assert_eq!(group(0x1_0000), Err(Status::CONSTRAINT_ERROR));
}

// req: CORE-9.10.5.7-014, CORE-9.10.5.7-016
#[test]
fn targets_need_a_valid_field_combination() {
    let l = Limits::MINIMUM;
    let t = |tg: Target| validate_entry(&entry(1, Privilege::View, AuthMode::Case, &[], &[tg]), &l);
    assert_eq!(
        t(Target {
            cluster: Some(6),
            ..Default::default()
        }),
        Ok(())
    );
    assert_eq!(
        t(Target {
            cluster: Some(6),
            device_type: Some(0x010D),
            ..Default::default()
        }),
        Ok(())
    );
    assert_eq!(t(Target::default()), Err(Status::CONSTRAINT_ERROR));
    assert_eq!(
        t(Target {
            endpoint: Some(1),
            device_type: Some(0x010D),
            cluster: None
        }),
        Err(Status::CONSTRAINT_ERROR)
    );
    assert_eq!(
        t(Target {
            endpoint: Some(1),
            device_type: Some(0x010D),
            cluster: Some(6)
        }),
        Err(Status::CONSTRAINT_ERROR)
    );
}

// req: CORE-9.10.5.7-008, CORE-9.10.5.7-015, CORE-2.11.1.1-001
#[test]
fn too_many_subjects_or_targets_exhaust_resources() {
    let l = Limits::MINIMUM;
    assert!(l.valid());
    assert!(
        !Limits {
            entries_per_fabric: 3,
            ..l
        }
        .valid()
    );
    let subjects: Vec<u64> = (1..=5).collect();
    assert_eq!(
        validate_entry(
            &entry(1, Privilege::View, AuthMode::Case, &subjects, &[]),
            &l
        ),
        Err(Status::RESOURCE_EXHAUSTED)
    );
    let tg = Target {
        cluster: Some(6),
        ..Default::default()
    };
    assert_eq!(
        validate_entry(
            &entry(1, Privilege::View, AuthMode::Case, &[], &[tg; 4]),
            &l
        ),
        Err(Status::RESOURCE_EXHAUSTED)
    );
}

// req: CORE-6.6.2.1.2-002, CORE-6.6.2.1.2-003, CORE-6.6.2.1.2-004, CORE-6.6.2.1.2-006, CORE-6.6.2.1.2-007, CORE-6.6.2.1.2-009
#[test]
fn cat_identifier_constants() {
    assert_eq!(
        cat_subject(u32::from(CAT_ADMINISTRATOR) << 16 | u32::from(CAT_INITIAL_VERSION)),
        0xFFFF_FFFD_FFFF_0001
    );
    assert_eq!(cat_id(cat_subject(u32::from(CAT_ANCHOR) << 16 | 1)), 0xFFFE);
    assert!(is_valid_cat(0xFFFF_0001) && !is_valid_cat(0xFFFF_0000));
}
