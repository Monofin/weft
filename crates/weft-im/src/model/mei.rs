//! Manufacturer Extensible Identifiers (7.21).

/// The source an MEI prefix encodes (Table 100).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// 0x0000: standard, or scoped to the containing cluster.
    StandardOrScoped,
    /// A manufacturer code, 0x0001 to 0xFFF0.
    Manufacturer(u16),
    /// A test vendor, 0xFFF1 to 0xFFF4.
    TestVendor(u16),
}

/// The kinds of identifier that are MEIs (Table 102).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdKind {
    /// Device Type ID.
    DeviceType,
    /// Cluster ID.
    Cluster,
    /// Attribute ID.
    Attribute,
    /// Event ID.
    Event,
    /// Command ID.
    Command,
    /// Field ID.
    Field,
}

/// The prefix's source, or `None` for an invalid prefix (0xFFF5 and up).
pub fn source(mei: u32) -> Option<Source> {
    match (mei >> 16) as u16 {
        0 => Some(Source::StandardOrScoped),
        p @ 0x0001..=0xFFF0 => Some(Source::Manufacturer(p)),
        p @ 0xFFF1..=0xFFF4 => Some(Source::TestVendor(p)),
        _ => None,
    }
}

/// The suffix (bits 15..0).
pub fn suffix(mei: u32) -> u16 {
    mei as u16
}

/// Whether `id` is a valid identifier of this kind (Table 102, 7.21.2.2).
/// For 8-bit suffix ranges, the upper suffix byte is zero.
pub fn valid(kind: IdKind, id: u32) -> bool {
    let Some(src) = source(id) else { return false };
    let s = suffix(id);
    // Table 101: suffix 0xFFFF is not an item.
    if s == 0xFFFF {
        return false;
    }
    let std = src == Source::StandardOrScoped;
    match kind {
        IdKind::DeviceType => s <= 0xBFFF,
        IdKind::Cluster => {
            if std {
                s <= 0x7FFF
            } else {
                (0xFC00..=0xFFFE).contains(&s)
            }
        }
        // Global attributes are standard 0xF000..0xFFFE; non-global ones
        // scoped or manufacturer 0x0000..0x4FFF.
        IdKind::Attribute => (std && (0xF000..=0xFFFE).contains(&s)) || s <= 0x4FFF,
        IdKind::Event => s <= 0xFF,
        // Standard global 0xE0..0xFF, scoped 0x00..0xDF, manufacturer
        // 0x00..0xFF: any 8-bit suffix.
        IdKind::Command => s <= 0xFF,
        // Standard global 0xE0..0xFE, scoped or manufacturer 0x00..0xDF.
        IdKind::Field => (std && (0xE0..=0xFE).contains(&s)) || s <= 0xDF,
    }
}

/// Whether an identifier is manufacturer-specific (prefix not zero), as
/// the WildcardSkipCustomElements flag tests (8.2.1.7).
pub fn is_custom(id: u32) -> bool {
    id >> 16 != 0
}

/// The TLV tag of a Field ID (10.3.10): a context tag for a standard or
/// scoped field (CORE-10.3.10-001); for a manufacturer's field, a fully
/// qualified tag with the manufacturer code as Vendor ID, profile 0 and the
/// suffix as tag number (CORE-10.3.10-002). Test vendors are manufacturer
/// codes here too. `None` for an ID no tag can carry.
pub fn field_tag(id: u32) -> Option<weft_tlv::Tag> {
    match source(id)? {
        Source::StandardOrScoped => u8::try_from(id).ok().map(weft_tlv::Tag::Context),
        Source::Manufacturer(p) | Source::TestVendor(p) => Some(weft_tlv::Tag::FullyQualified {
            vendor_id: p,
            profile: 0,
            tag: suffix(id).into(),
        }),
    }
}

/// The Field ID a TLV tag carries: the inverse of [`field_tag`].
pub fn field_id(tag: weft_tlv::Tag) -> Option<u32> {
    match tag {
        weft_tlv::Tag::Context(t) => Some(t.into()),
        weft_tlv::Tag::FullyQualified {
            vendor_id,
            profile: 0,
            tag,
        } if vendor_id != 0 && vendor_id <= 0xFFF4 => u16::try_from(tag)
            .ok()
            .map(|t| (u32::from(vendor_id) << 16) | u32::from(t)),
        _ => None,
    }
}
