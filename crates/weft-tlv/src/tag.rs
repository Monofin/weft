use core::cmp::Ordering;

use crate::tag_control as tc;

/// A Vendor ID and profile number pair, which with a tag number makes a
/// profile-specific tag (A.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileId {
    /// 16-bit Vendor ID.
    pub vendor_id: u16,
    /// 16-bit profile number.
    pub profile: u16,
}

impl ProfileId {
    /// The Matter Common Profile.
    ///
    /// A.8.3 names the Matter Common Profile but the specification gives no
    /// Vendor ID or profile number for it. Weft takes Vendor ID 0x0000, which
    /// Table 1 of 2.5.2 allocates to "Matter Standard", and profile number 0.
    /// This matters only for canonical ordering (A.2.4) of common profile tags
    /// against fully-qualified ones; see the development notes.
    pub const MATTER_COMMON: Self = Self {
        vendor_id: 0x0000,
        profile: 0x0000,
    };
}

/// The tag of a TLV element (A.2, A.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tag {
    /// No tag (A.2.3, A.8.5).
    Anonymous,
    /// An 8-bit context-specific tag (A.2.2, A.8.4).
    Context(u8),
    /// A tag of the Matter Common Profile (A.8.3).
    CommonProfile(u32),
    /// A profile-specific tag whose Vendor ID and profile number come from the
    /// protocol context (A.8.2).
    ImplicitProfile(u32),
    /// A profile-specific tag with all three fields (A.8.1).
    FullyQualified {
        /// Vendor ID.
        vendor_id: u16,
        /// Profile number.
        profile: u16,
        /// Tag number.
        tag: u32,
    },
}

impl Tag {
    /// The tag control field value this tag encodes with (A.7.2, A.8).
    ///
    /// The narrow form is used whenever the tag number fits in 16 bits
    /// (CORE-A.8.1-001: 16 bits for tag numbers under 65536, 32 bits for
    /// the rest).
    pub(crate) fn control(&self) -> u8 {
        match *self {
            Tag::Anonymous => tc::ANONYMOUS,
            Tag::Context(_) => tc::CONTEXT,
            Tag::CommonProfile(n) if n < 0x1_0000 => tc::COMMON_2,
            Tag::CommonProfile(_) => tc::COMMON_4,
            Tag::ImplicitProfile(n) if n < 0x1_0000 => tc::IMPLICIT_2,
            Tag::ImplicitProfile(_) => tc::IMPLICIT_4,
            Tag::FullyQualified { tag, .. } if tag < 0x1_0000 => tc::FULLY_QUALIFIED_6,
            Tag::FullyQualified { .. } => tc::FULLY_QUALIFIED_8,
        }
    }

    /// Appends the tag octets (A.8), little-endian.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        match *self {
            Tag::Anonymous => {}
            Tag::Context(n) => out.push(n),
            Tag::CommonProfile(n) | Tag::ImplicitProfile(n) => {
                if n < 0x1_0000 {
                    out.extend_from_slice(&(n as u16).to_le_bytes());
                } else {
                    out.extend_from_slice(&n.to_le_bytes());
                }
            }
            Tag::FullyQualified {
                vendor_id,
                profile,
                tag,
            } => {
                out.extend_from_slice(&vendor_id.to_le_bytes());
                out.extend_from_slice(&profile.to_le_bytes());
                if tag < 0x1_0000 {
                    out.extend_from_slice(&(tag as u16).to_le_bytes());
                } else {
                    out.extend_from_slice(&tag.to_le_bytes());
                }
            }
        }
    }

    /// Number of tag octets for a tag control value (A.8).
    pub(crate) fn encoded_len(control: u8) -> usize {
        match control {
            tc::ANONYMOUS => 0,
            tc::CONTEXT => 1,
            tc::COMMON_2 | tc::IMPLICIT_2 => 2,
            tc::COMMON_4 | tc::IMPLICIT_4 => 4,
            tc::FULLY_QUALIFIED_6 => 6,
            _ => 8,
        }
    }

    /// Decodes tag octets for a tag control value. `bytes` holds exactly
    /// [`Tag::encoded_len`] octets.
    pub(crate) fn read(control: u8, b: &[u8]) -> Tag {
        let u16_at = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        match control {
            tc::ANONYMOUS => Tag::Anonymous,
            tc::CONTEXT => Tag::Context(b[0]),
            tc::COMMON_2 => Tag::CommonProfile(u16_at(0).into()),
            tc::COMMON_4 => Tag::CommonProfile(u32_at(0)),
            tc::IMPLICIT_2 => Tag::ImplicitProfile(u16_at(0).into()),
            tc::IMPLICIT_4 => Tag::ImplicitProfile(u32_at(0)),
            tc::FULLY_QUALIFIED_6 => Tag::FullyQualified {
                vendor_id: u16_at(0),
                profile: u16_at(2),
                tag: u16_at(4).into(),
            },
            _ => Tag::FullyQualified {
                vendor_id: u16_at(0),
                profile: u16_at(2),
                tag: u32_at(4),
            },
        }
    }

    /// The (Vendor ID, profile, tag number) of a profile-specific tag, with
    /// implicit tags resolved against `implicit`. `None` for anonymous and
    /// context tags, and for implicit tags when no profile is given.
    pub fn profile_parts(&self, implicit: Option<ProfileId>) -> Option<(ProfileId, u32)> {
        match *self {
            Tag::Anonymous | Tag::Context(_) => None,
            Tag::CommonProfile(n) => Some((ProfileId::MATTER_COMMON, n)),
            Tag::ImplicitProfile(n) => implicit.map(|p| (p, n)),
            Tag::FullyQualified {
                vendor_id,
                profile,
                tag,
            } => Some((ProfileId { vendor_id, profile }, tag)),
        }
    }

    /// Canonical ordering of tags (A.2.4).
    ///
    /// Anonymous tags come first (CORE-A.2.4-002), then context-specific tags
    /// (CORE-A.2.4-003) in numeric order (CORE-A.2.4-004), then
    /// profile-specific tags by Vendor ID (CORE-A.2.4-005), profile number
    /// (CORE-A.2.4-006) and tag number (CORE-A.2.4-007).
    ///
    /// Implicit profile tags are resolved against `implicit`; when it is
    /// `None` they sort after every other profile-specific tag, by tag number.
    pub fn canonical_cmp(&self, other: &Tag, implicit: Option<ProfileId>) -> Ordering {
        fn class(t: &Tag) -> u8 {
            match t {
                Tag::Anonymous => 0,
                Tag::Context(_) => 1,
                _ => 2,
            }
        }
        match class(self).cmp(&class(other)) {
            Ordering::Equal => {}
            o => return o,
        }
        match (self, other) {
            (Tag::Anonymous, Tag::Anonymous) => Ordering::Equal,
            (Tag::Context(a), Tag::Context(b)) => a.cmp(b),
            _ => {
                let key = |t: &Tag| match t.profile_parts(implicit) {
                    Some((p, n)) => (0u8, p.vendor_id, p.profile, n),
                    None => match t {
                        Tag::ImplicitProfile(n) => (1u8, 0, 0, *n),
                        _ => unreachable!("only profile-specific tags reach here"),
                    },
                };
                key(self).cmp(&key(other))
            }
        }
    }
}
