//! Cluster definitions, instances and global attributes (7.6, 7.7, 7.10,
//! 7.11, 7.13, 7.3.14, 7.3.16).

use std::collections::BTreeSet;

use weft_im::Priority;
use weft_im::model::cluster::*;
use weft_im::model::types::*;
use weft_tlv::Value;

static NO_FIELDS: [Field; 0] = [];

const FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "LT",
        name: "Lighting",
        conformance: "",
    },
    FeatureDef {
        bit: 1,
        code: "AA",
        name: "Alpha",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 2,
        code: "BB",
        name: "Beta",
        conformance: "O.a",
    },
    FeatureDef {
        bit: 3,
        code: "DP",
        name: "Dependent",
        conformance: "LT",
    },
];

static BOOL: DataType = t::BOOL;
static U8: DataType = t::UINT8;
static U16: DataType = t::UINT16;

const ATTRS: [AttributeDef; 5] = [
    AttributeDef::rw(0x0000, "OnOff", &BOOL, "M").q(quality::SCENE | quality::NON_VOLATILE),
    AttributeDef::ro(0x0001, "Level", &U8, "LT"),
    AttributeDef::ro(0x0002, "Extra", &U16, "O"),
    AttributeDef::ro(0x0003, "Old", &U8, "D"),
    AttributeDef::rw(0x0004, "Secret", &U8, "O").timed(),
];

const COMMANDS: [CommandDef; 3] = [
    CommandDef::request(0x00, "Toggle", Response::Status, &NO_FIELDS, "M"),
    CommandDef::request(0x01, "Query", Response::Command(0x02), &NO_FIELDS, "O"),
    CommandDef::response(0x02, "QueryResponse", &NO_FIELDS, "Query"),
];

const EVENTS: [EventDef; 1] = [EventDef {
    id: 0x00,
    name: "Changed",
    priority: Priority::Info,
    read: Privilege::View,
    fabric_sensitive: false,
    fields: &NO_FIELDS,
    conformance: "O",
}];

static SAMPLE: ClusterDef = ClusterDef {
    id: 0x0042,
    name: "Sample",
    revision: 3,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRS,
    commands: &COMMANDS,
    events: &EVENTS,
};

static PLAIN: ClusterDef = ClusterDef {
    id: 0x0043,
    name: "Plain",
    revision: 1,
    classification: Classification::Utility,
    quality: 0,
    features: &[],
    attributes: &[],
    commands: &[],
    events: &[],
};

const AA: u32 = 1 << 1;
const BB: u32 = 1 << 2;
const LT: u32 = 1 << 0;
const DP: u32 = 1 << 3;

fn cfg(feature_map: u32) -> InstanceConfig {
    InstanceConfig {
        feature_map,
        ..Default::default()
    }
}

fn ids(v: &Value) -> Vec<u64> {
    match v {
        Value::Array(es) => es
            .iter()
            .map(|e| match e.value {
                Value::Unsigned(u) => u,
                _ => panic!("not unsigned"),
            })
            .collect(),
        _ => panic!("not an array"),
    }
}

fn with(def: ClusterDef) -> &'static ClusterDef {
    Box::leak(Box::new(def))
}

// req: CORE-7.11-002, CORE-7.11-005, CORE-7.11-006, CORE-7.11-014, CORE-7.11-015, CORE-7.11-016, CORE-7.6-001, CORE-7.6-002
#[test]
fn well_formed_definition_passes_the_checks() {
    assert_eq!(SAMPLE.check(), Vec::<String>::new());
    assert_eq!(PLAIN.check(), Vec::<String>::new());
    // Defaults: read View, write Operate, invoke Operate (CORE-7.6-002).
    let a = SAMPLE.attribute(0x0000).unwrap();
    assert_eq!(
        (a.read, a.write),
        (Some(Privilege::View), Some(Privilege::Operate))
    );
    assert_eq!(
        SAMPLE.command(0x00).unwrap().invoke,
        Some(Privilege::Operate)
    );
    assert_eq!(SAMPLE.command(0x02).unwrap().direction, Direction::ToClient);
    // The global attributes are found through any definition.
    assert_eq!(
        SAMPLE.attribute(global::FEATURE_MAP).unwrap().name,
        "FeatureMap"
    );
    assert!(SAMPLE.attribute(0x0099).is_none());
}

// req: CORE-7.13.1-002, CORE-7.13.1-004, CORE-7.10.1-002
#[test]
fn cluster_revision_starts_at_one() {
    let d = with(ClusterDef {
        revision: 0,
        ..PLAIN
    });
    assert!(d.check().iter().any(|p| p.contains("ClusterRevision")));
    let i = ClusterInstance::new(&SAMPLE, &cfg(AA), 1).unwrap();
    assert_eq!(i.global(global::CLUSTER_REVISION), Some(Value::Unsigned(3)));
    let g = SAMPLE.attribute(global::CLUSTER_REVISION).unwrap();
    assert!(g.write.is_none() && g.has(quality::FIXED));
}

// req: CORE-7.6-006, CORE-7.6-009, CORE-7.6-010, CORE-7.6.2-001
#[test]
fn privileges_are_single_and_consistent() {
    static A: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &U8, "M")
        .access(Some(Privilege::Manage), Some(Privilege::Operate))];
    assert!(
        with(ClusterDef {
            attributes: &A,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("below read"))
    );
    static B: [AttributeDef; 1] =
        [AttributeDef::rw(0, "X", &U8, "M").access(None, Some(Privilege::View))];
    assert!(
        with(ClusterDef {
            attributes: &B,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("write-only"))
    );
    static C: [AttributeDef; 1] =
        [AttributeDef::rw(0, "X", &U8, "M").access(Some(Privilege::View), Some(Privilege::View))];
    assert!(
        !with(ClusterDef {
            attributes: &C,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
}

// req: CORE-7.11-003, CORE-7.11-004, CORE-7.6.3-002
#[test]
fn response_commands_have_no_privilege() {
    static C: [CommandDef; 2] = [
        CommandDef::request(0, "Q", Response::Command(1), &NO_FIELDS, "M"),
        CommandDef::response(1, "R", &NO_FIELDS, "M").privilege(Privilege::Operate),
    ];
    assert!(
        with(ClusterDef {
            commands: &C,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("response with a privilege"))
    );
    static D: [CommandDef; 1] = [CommandDef::request(
        0,
        "Q",
        Response::Command(7),
        &NO_FIELDS,
        "M",
    )];
    assert!(
        with(ClusterDef {
            commands: &D,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("missing response"))
    );
}

// req: CORE-7.7.5-002
#[test]
fn large_message_quality_on_both_request_and_response() {
    static C: [CommandDef; 2] = [
        CommandDef::request(0, "Q", Response::Command(1), &NO_FIELDS, "M").large(),
        CommandDef::response(1, "R", &NO_FIELDS, "M"),
    ];
    assert!(
        with(ClusterDef {
            commands: &C,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("differ in L"))
    );
    static D: [CommandDef; 2] = [
        CommandDef::request(0, "Q", Response::Command(1), &NO_FIELDS, "M").large(),
        CommandDef::response(1, "R", &NO_FIELDS, "M").large(),
    ];
    assert!(
        with(ClusterDef {
            commands: &D,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
}

// req: CORE-7.7.2-001, CORE-7.7.9-001, CORE-7.7.1-001, CORE-7.7.8-004
#[test]
fn qualities_fit_their_attributes() {
    static S: DataType = t::STRING;
    static A: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &U8, "M").q(quality::FIXED)];
    assert!(
        with(ClusterDef {
            attributes: &A,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("Fixed but writable"))
    );
    static B: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &S, "M").q(quality::SCENE)];
    assert!(
        with(ClusterDef {
            attributes: &B,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("Scene"))
    );
    static U64: DataType = t::UINT64;
    static C: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &U64, "M").q(quality::SCENE)];
    assert!(
        !with(ClusterDef {
            attributes: &C,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
    static D: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &U8, "M")
        .access(None, Some(Privilege::Operate))
        .q(quality::CHANGES_OMITTED)];
    assert!(
        with(ClusterDef {
            attributes: &D,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("C or Q"))
    );
    static E: [AttributeDef; 1] =
        [AttributeDef::ro(0, "X", &U8, "M").q(quality::QUIETER_REPORTING)];
    assert!(
        with(ClusterDef {
            attributes: &E,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
}

// req: CORE-7.6.4.1-001, CORE-7.6.4.2-001, CORE-7.6.5-003, CORE-7.18.1-006, CORE-7.19.1.8-012, CORE-7.19.1.9-008
#[test]
fn fabric_scoped_attributes_are_lists_of_fabric_scoped_structs() {
    static IDX: DataType = t::FABRIC_IDX;
    static FIELDS: [Field; 1] = [Field {
        id: 1,
        name: "Note",
        ty: &U8,
        conformance: "M",
        fabric_sensitive: true,
    }];
    static SCOPED: StructDef = StructDef {
        name: "Entry",
        fields: &FIELDS,
        fabric_scoped: true,
    };
    static PLAIN_S: StructDef = StructDef {
        name: "Plain",
        fields: &[],
        fabric_scoped: false,
    };
    static E: DataType = DataType {
        kind: Kind::Struct(&SCOPED),
        nullable: false,
        constraint: Constraint::All,
    };
    static P: DataType = DataType {
        kind: Kind::Struct(&PLAIN_S),
        nullable: false,
        constraint: Constraint::All,
    };
    static L: DataType = DataType {
        kind: Kind::List(&E),
        nullable: false,
        constraint: Constraint::All,
    };
    static LP: DataType = DataType {
        kind: Kind::List(&P),
        nullable: false,
        constraint: Constraint::All,
    };
    static LN: DataType = L.nullable();
    static GOOD: [AttributeDef; 1] = [AttributeDef::rw(0, "Entries", &L, "M").fabric(true)];
    assert_eq!(
        with(ClusterDef {
            attributes: &GOOD,
            ..PLAIN
        })
        .check(),
        Vec::<String>::new()
    );
    static BAD1: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &LP, "M").fabric(false)];
    assert!(
        !with(ClusterDef {
            attributes: &BAD1,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
    static BAD2: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &IDX, "M").fabric(false)];
    assert!(
        !with(ClusterDef {
            attributes: &BAD2,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
    // Fabric-sensitive data is always fabric-scoped.
    static BAD3: [AttributeDef; 1] = [AttributeDef {
        fabric_sensitive: true,
        ..AttributeDef::rw(0, "X", &L, "M")
    }];
    assert!(
        with(ClusterDef {
            attributes: &BAD3,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("fabric-sensitive"))
    );
    static BAD4: [AttributeDef; 1] = [AttributeDef::rw(0, "X", &LN, "M").fabric(false)];
    assert!(
        with(ClusterDef {
            attributes: &BAD4,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("nullable"))
    );
    // A fabric-sensitive field only in a fabric-scoped struct.
    static SF: StructDef = StructDef {
        name: "Loose",
        fields: &FIELDS,
        fabric_scoped: false,
    };
    static SFT: DataType = DataType {
        kind: Kind::Struct(&SF),
        nullable: false,
        constraint: Constraint::All,
    };
    static BAD5: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &SFT, "M")];
    assert!(
        !with(ClusterDef {
            attributes: &BAD5,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
    // A fabric-scoped struct outside a list.
    static BAD6: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &E, "M")];
    assert!(
        !with(ClusterDef {
            attributes: &BAD6,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
}

// req: CORE-7.6.10-002
#[test]
fn timed_applies_to_writable_attributes() {
    static A: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &U8, "M").timed()];
    assert!(
        with(ClusterDef {
            attributes: &A,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("timed"))
    );
    assert!(SAMPLE.attribute(0x0004).unwrap().timed);
}

// req: CORE-7.3.14-002, CORE-7.3.14-010, CORE-7.3.14-012, CORE-7.3.14-013
#[test]
fn choice_sets_are_checked_across_the_definition() {
    // A set of one element.
    static F1: [FeatureDef; 1] = [FeatureDef {
        bit: 0,
        code: "AA",
        name: "A",
        conformance: "O.a",
    }];
    assert!(
        with(ClusterDef {
            features: &F1,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("choice set a"))
    );
    // Differing parameters within a set.
    static F2: [FeatureDef; 3] = [
        FeatureDef {
            bit: 0,
            code: "AA",
            name: "A",
            conformance: "O.a",
        },
        FeatureDef {
            bit: 1,
            code: "BB",
            name: "B",
            conformance: "O.a+",
        },
        FeatureDef {
            bit: 2,
            code: "CC",
            name: "C",
            conformance: "O.a+",
        },
    ];
    assert!(
        with(ClusterDef {
            features: &F2,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("differing"))
    );
    // n above the set size minus one.
    static F3: [FeatureDef; 2] = [
        FeatureDef {
            bit: 0,
            code: "AA",
            name: "A",
            conformance: "O.a2",
        },
        FeatureDef {
            bit: 1,
            code: "BB",
            name: "B",
            conformance: "O.a2",
        },
    ];
    assert!(
        with(ClusterDef {
            features: &F3,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("out of range"))
    );
    // One set in two tables.
    static F4: [FeatureDef; 2] = [
        FeatureDef {
            bit: 0,
            code: "AA",
            name: "A",
            conformance: "O.a",
        },
        FeatureDef {
            bit: 1,
            code: "BB",
            name: "B",
            conformance: "O.a",
        },
    ];
    static A4: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &U8, "O.a")];
    assert!(
        with(ClusterDef {
            features: &F4,
            attributes: &A4,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("spans tables"))
    );
}

// req: CORE-7.19.1.8-001, CORE-7.19.1.2-003
#[test]
fn type_shapes_are_checked() {
    static INNER: DataType = DataType {
        kind: Kind::List(&U8),
        nullable: false,
        constraint: Constraint::All,
    };
    static OUTER: DataType = DataType {
        kind: Kind::List(&INNER),
        nullable: false,
        constraint: Constraint::All,
    };
    static A: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &OUTER, "M")];
    assert!(
        with(ClusterDef {
            attributes: &A,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("list of lists"))
    );
    static BITS: [Bit; 1] = [Bit {
        bit: 0,
        width: 1,
        name: "Opt",
        conformance: "O",
    }];
    static BM: DataType = DataType {
        kind: Kind::Bitmap {
            bytes: 1,
            bits: &BITS,
        },
        nullable: false,
        constraint: Constraint::All,
    };
    static B: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &BM, "M")];
    assert!(
        with(ClusterDef {
            attributes: &B,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("purely optional"))
    );
}

// req: CORE-7.13.2-001, CORE-7.13.2-002, CORE-7.13.2-003, CORE-7.13.2-004, CORE-7.13.2-005, CORE-7.3.16-001, CORE-7.3.16-004
#[test]
fn feature_map_reflects_supported_features() {
    let i = ClusterInstance::new(&SAMPLE, &cfg(LT | DP | AA), 1).unwrap();
    assert_eq!(
        i.global(global::FEATURE_MAP),
        Some(Value::Unsigned((LT | DP | AA).into()))
    );
    assert!(i.feature("LT") && i.feature("AA") && !i.feature("BB"));
    // An undefined bit.
    assert!(matches!(
        ClusterInstance::new(&SAMPLE, &cfg(AA | 1 << 9), 1),
        Err(ConfigError::Feature(_))
    ));
    // An optional feature may be left out.
    assert!(ClusterInstance::new(&SAMPLE, &cfg(AA), 1).is_ok());
}

// req: CORE-7.13.2-010
#[test]
fn feature_map_is_zero_without_features() {
    let i = ClusterInstance::new(&PLAIN, &cfg(0), 0).unwrap();
    assert_eq!(i.global(global::FEATURE_MAP), Some(Value::Unsigned(0)));
    assert!(ClusterInstance::new(&PLAIN, &cfg(1), 0).is_err());
}

// req: CORE-7.3.16-002, CORE-7.3.16-003
#[test]
fn feature_conformance_constrains_the_bits() {
    // DP is mandatory with LT and disallowed without it.
    assert!(matches!(
        ClusterInstance::new(&SAMPLE, &cfg(AA | DP), 1),
        Err(ConfigError::Feature(_))
    ));
    assert!(matches!(
        ClusterInstance::new(&SAMPLE, &cfg(AA | LT), 1),
        Err(ConfigError::Feature(_))
    ));
    assert!(ClusterInstance::new(&SAMPLE, &cfg(AA | LT | DP), 1).is_ok());
}

// req: CORE-7.3.16-005, CORE-7.3.14-003, CORE-7.3.14-006, CORE-7.3.14-014, CORE-7.3.14-021
#[test]
fn feature_choice_sets_are_enforced() {
    assert_eq!(
        ClusterInstance::new(&SAMPLE, &cfg(0), 1).unwrap_err(),
        ConfigError::Choice('a')
    );
    assert_eq!(
        ClusterInstance::new(&SAMPLE, &cfg(AA | BB), 1).unwrap_err(),
        ConfigError::Choice('a')
    );
    assert!(ClusterInstance::new(&SAMPLE, &cfg(BB), 1).is_ok());
}

// req: CORE-7.13.3-001, CORE-7.13.3-002, CORE-7.10-003
#[test]
fn attribute_list_lists_supported_attributes() {
    let i = ClusterInstance::new(
        &SAMPLE,
        &InstanceConfig {
            attributes: BTreeSet::from([0x0002]),
            ..cfg(AA)
        },
        1,
    )
    .unwrap();
    assert_eq!(
        ids(&i.global(global::ATTRIBUTE_LIST).unwrap()),
        vec![0x0000, 0x0002, 0xFFF8, 0xFFF9, 0xFFFB, 0xFFFC, 0xFFFD]
    );
    assert!(
        i.has_attribute(0x0002) && !i.has_attribute(0x0001) && !i.has_attribute(global::EVENT_LIST)
    );
    // A feature brings in its attributes.
    let i = ClusterInstance::new(&SAMPLE, &cfg(LT | DP | AA), 1).unwrap();
    assert!(i.has_attribute(0x0001));
    // Deprecated and unknown elements are refused.
    let bad = InstanceConfig {
        attributes: BTreeSet::from([0x0003]),
        ..cfg(AA)
    };
    assert_eq!(
        ClusterInstance::new(&SAMPLE, &bad, 1).unwrap_err(),
        ConfigError::Disallowed("Old".into())
    );
    let bad = InstanceConfig {
        attributes: BTreeSet::from([0x0077]),
        ..cfg(AA)
    };
    assert_eq!(
        ClusterInstance::new(&SAMPLE, &bad, 1).unwrap_err(),
        ConfigError::Unknown(0x77)
    );
}

// req: CORE-7.13.4-001, CORE-7.13.4-002, CORE-7.13.4-003, CORE-7.13.5-001, CORE-7.13.5-002, CORE-7.13.5-003, CORE-7.11-007
#[test]
fn command_lists_pair_requests_with_responses() {
    let i = ClusterInstance::new(&SAMPLE, &cfg(AA), 1).unwrap();
    assert_eq!(
        ids(&i.global(global::ACCEPTED_COMMAND_LIST).unwrap()),
        vec![0x00]
    );
    assert_eq!(
        ids(&i.global(global::GENERATED_COMMAND_LIST).unwrap()),
        Vec::<u64>::new()
    );
    let i = ClusterInstance::new(
        &SAMPLE,
        &InstanceConfig {
            commands: BTreeSet::from([0x01]),
            ..cfg(AA)
        },
        1,
    )
    .unwrap();
    assert_eq!(
        ids(&i.global(global::ACCEPTED_COMMAND_LIST).unwrap()),
        vec![0x00, 0x01]
    );
    assert_eq!(
        ids(&i.global(global::GENERATED_COMMAND_LIST).unwrap()),
        vec![0x02]
    );
    assert!(i.accepts(0x01) && !i.accepts(0x02));
}

// req: CORE-7.10.3-001, CORE-7.10.3-002
#[test]
fn data_version_wraps_to_zero() {
    let mut a = ClusterInstance::new(&SAMPLE, &cfg(AA), u32::MAX - 1).unwrap();
    let b = ClusterInstance::new(&SAMPLE, &cfg(AA), 7).unwrap();
    assert_eq!(a.bump(), u32::MAX);
    assert_eq!(a.bump(), 0);
    assert_eq!(a.bump(), 1);
    // Each instance keeps its own version.
    assert_eq!(b.data_version, 7);
}

// req: CORE-7.11-008
#[test]
fn optional_writability_and_events_follow_configuration() {
    let c = InstanceConfig {
        attributes: BTreeSet::from([0x0004]),
        events: BTreeSet::from([0x00]),
        ..cfg(AA)
    };
    let i = ClusterInstance::new(&SAMPLE, &c, 1).unwrap();
    assert!(i.writable.contains(&0x0000) && i.writable.contains(&0x0004));
    assert!(i.has_event(0x00));
    let i = ClusterInstance::new(&SAMPLE, &cfg(AA), 1).unwrap();
    assert!(!i.has_event(0x00));
}

// req: CORE-7.19.1.9-001, CORE-7.19.1.9-010
#[test]
fn structs_carry_no_constraint_or_explicit_fabric_index() {
    static FIELDS: [Field; 1] = [Field {
        id: 0,
        name: "A",
        ty: &U8,
        conformance: "M",
        fabric_sensitive: false,
    }];
    static S: StructDef = StructDef {
        name: "S",
        fields: &FIELDS,
        fabric_scoped: false,
    };
    static PLAIN_T: DataType = DataType {
        kind: Kind::Struct(&S),
        nullable: false,
        constraint: Constraint::All,
    };
    static BOUNDED: DataType = DataType {
        kind: Kind::Struct(&S),
        nullable: false,
        constraint: Constraint::Max(3),
    };
    static OK: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &PLAIN_T, "M")];
    static BAD: [AttributeDef; 1] = [AttributeDef::ro(0, "X", &BOUNDED, "M")];
    assert!(
        with(ClusterDef {
            attributes: &OK,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
    assert!(
        with(ClusterDef {
            attributes: &BAD,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("constraint"))
    );
    // A fabric-scoped struct does not list the global FabricIndex.
    static IDX: DataType = t::FABRIC_IDX;
    static LISTED: [Field; 1] = [Field {
        id: 0xFE,
        name: "FabricIndex",
        ty: &IDX,
        conformance: "M",
        fabric_sensitive: false,
    }];
    static FS: StructDef = StructDef {
        name: "Entry",
        fields: &LISTED,
        fabric_scoped: true,
    };
    static FST: DataType = DataType {
        kind: Kind::Struct(&FS),
        nullable: false,
        constraint: Constraint::All,
    };
    static FSL: DataType = DataType {
        kind: Kind::List(&FST),
        nullable: false,
        constraint: Constraint::All,
    };
    static LISTS: [AttributeDef; 1] = [AttributeDef::rw(0, "Entries", &FSL, "M").fabric(false)];
    assert!(
        with(ClusterDef {
            attributes: &LISTS,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("FabricIndex"))
    );
}

// req: CORE-7.21.3-002
#[test]
fn manufacturer_extensions_extend_standard_clusters_only() {
    static EXT: [AttributeDef; 1] = [AttributeDef::ro(0xFFF1_0000, "Ext", &U8, "M")];
    // On a standard cluster: allowed.
    assert!(
        with(ClusterDef {
            attributes: &EXT,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
    // On the same manufacturer's own cluster: its own element.
    assert!(
        with(ClusterDef {
            id: 0xFFF1_FC00,
            attributes: &EXT,
            ..PLAIN
        })
        .check()
        .is_empty()
    );
    // On another manufacturer's cluster: not allowed.
    assert!(
        with(ClusterDef {
            id: 0xFFF2_FC00,
            attributes: &EXT,
            ..PLAIN
        })
        .check()
        .iter()
        .any(|p| p.contains("another manufacturer"))
    );
}
