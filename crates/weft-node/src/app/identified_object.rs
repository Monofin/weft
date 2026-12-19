//! The Identified Object semantic tag namespace (Standard Namespaces 28,
//! namespace 0x49), provisional with the ambient context sensing it
//! serves and so built only with the `provisional` feature: the tags a
//! sensor puts on an object it detected, and the rule that it uses the
//! most specific tag it is able to give.
#![cfg(feature = "provisional")]

/// Namespace ID.
pub const NAMESPACE: u8 = 0x49;

/// The tags of the namespace.
pub mod tag {
    #![allow(missing_docs)]
    pub const UNKNOWN: u8 = 0x00;
    pub const ADULT: u8 = 0x01;
    pub const CHILD: u8 = 0x02;
    pub const PERSON: u8 = 0x03;
    pub const RVC: u8 = 0x04;
    pub const PET: u8 = 0x05;
    pub const DOG: u8 = 0x06;
    pub const CAT: u8 = 0x07;
    pub const ANIMAL: u8 = 0x08;
    pub const CAR: u8 = 0x09;
    pub const VEHICLE: u8 = 0x0A;
    pub const PACKAGE: u8 = 0x0B;
    pub const CLOTHES: u8 = 0x0C;
    /// The highest tag defined.
    pub const LAST: u8 = CLOTHES;
}

/// The name of a tag, `None` for one the namespace does not define.
pub fn name(t: u8) -> Option<&'static str> {
    use tag::*;
    Some(match t {
        UNKNOWN => "Unknown",
        ADULT => "Adult",
        CHILD => "Child",
        PERSON => "Person",
        RVC => "RVC",
        PET => "Pet",
        DOG => "Dog",
        CAT => "Cat",
        ANIMAL => "Animal",
        CAR => "Car",
        VEHICLE => "Vehicle",
        PACKAGE => "Package",
        CLOTHES => "Clothes",
        _ => return None,
    })
}

/// The more general tag a tag falls under: a dog or a cat is a pet, a pet
/// an animal; an adult or a child a person; a car a vehicle.
pub fn broader(t: u8) -> Option<u8> {
    use tag::*;
    match t {
        DOG | CAT => Some(PET),
        PET => Some(ANIMAL),
        ADULT | CHILD => Some(PERSON),
        CAR => Some(VEHICLE),
        _ => None,
    }
}

/// The tag a sensor whose identification can tell the tags in `enabled`
/// apart gives an object it identified as `detected` (as finely as it
/// can): the most specific enabled tag that covers it, so a sensor that
/// tells dogs from cats says Dog, never Pet, for a dog. Unknown when none
/// covers it.
pub fn tag_for(detected: u8, enabled: &[u8]) -> u8 {
    let mut t = Some(detected);
    while let Some(x) = t {
        if enabled.contains(&x) {
            return x;
        }
        t = broader(x);
    }
    tag::UNKNOWN
}

/// Whether `reported` is a tag a sensor enabling `enabled` may give an
/// object it identified as `detected`: the one [`tag_for`] picks, and not
/// a broader one while a more specific one is enabled.
pub fn specific_enough(reported: u8, detected: u8, enabled: &[u8]) -> bool {
    reported == tag_for(detected, enabled)
}
