//! Manufacturer Extensible Identifiers (7.21).

use weft_im::model::mei::*;

// req: CORE-7.21.2.1-001, CORE-7.21.2.2-001, CORE-7.21.2.2-002, CORE-7.19.2.29-001, CORE-7.19.2.30-001, CORE-7.19.2.31-001, CORE-7.19.2.32-001, CORE-7.19.2.33-001, CORE-7.19.2.34-001
#[test]
fn mei_ranges() {
    assert_eq!(source(0x0000_0006), Some(Source::StandardOrScoped));
    assert_eq!(source(0x000A_0001), Some(Source::Manufacturer(0x000A)));
    assert_eq!(source(0xFFF1_FC01), Some(Source::TestVendor(0xFFF1)));
    assert_eq!(source(0xFFFF_0000), None);
    assert_eq!(suffix(0x0001_FFFE), 0xFFFE);
    // Device types.
    assert!(valid(IdKind::DeviceType, 0x0016) && !valid(IdKind::DeviceType, 0xC000));
    // Clusters: standard 0x0000..0x7FFF, manufacturer 0xFC00..0xFFFE.
    assert!(valid(IdKind::Cluster, 0x0006));
    assert!(!valid(IdKind::Cluster, 0x8000));
    assert!(valid(IdKind::Cluster, 0x000C_FC01));
    assert!(!valid(IdKind::Cluster, 0x000C_0006));
    assert!(!valid(IdKind::Cluster, 0x0000_FC01));
    // Attributes: global standard, non-global scoped or manufacturer.
    assert!(valid(IdKind::Attribute, 0xFFFD));
    assert!(valid(IdKind::Attribute, 0x000A_0001));
    assert!(!valid(IdKind::Attribute, 0x000A_F000));
    assert!(!valid(IdKind::Attribute, 0x5000));
    // Events, commands, fields: 8-bit suffixes.
    assert!(valid(IdKind::Event, 0xFF) && !valid(IdKind::Event, 0x100));
    assert!(valid(IdKind::Command, 0xFE) && valid(IdKind::Command, 0x000A_00FF));
    assert!(valid(IdKind::Field, 0xFE) && !valid(IdKind::Field, 0x000A_00FE));
    assert!(valid(IdKind::Field, 0x000A_0001));
    assert!(!valid(IdKind::Field, 0xFFFF));
}

// req: CORE-7.21.3-001
#[test]
fn custom_elements() {
    assert!(!is_custom(0x0000_0006));
    assert!(is_custom(0x000A_0001));
    assert!(is_custom(0xFFF1_FC01));
}
