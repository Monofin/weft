//! Location data as a client presents it: floor numbers by region
//! (7.19.2.49), synthesized location names, and the Identified Object
//! namespace's general tags (Standard Namespaces 28).

/// Where the client operates, for numbering building levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Region {
    /// Level 1 is the street level (North American convention).
    NorthAmerica,
    /// Level 1 is one up from the street, which is the ground floor
    /// (European convention).
    Europe,
}

impl Region {
    /// The FloorNumber for a building level as people in the region
    /// number it, basements negative (CORE-7.19.2.49-005, -006). North
    /// America has no level 0: it is taken as level 1.
    pub fn floor_number(self, level: i32) -> i16 {
        let n = match self {
            Self::Europe => level,
            Self::NorthAmerica if level >= 1 => level - 1,
            Self::NorthAmerica => level.min(-1),
        };
        n.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
    }

    /// The level people in the region would call a FloorNumber.
    pub fn level(self, floor: i16) -> i32 {
        let f = i32::from(floor);
        match self {
            Self::Europe => f,
            Self::NorthAmerica if f >= 0 => f + 1,
            Self::NorthAmerica => f,
        }
    }

    /// How a floor is labelled to a user in the region (CORE-7.19.2.49-007
    /// to -009): basements, then the ground or first floor and up.
    pub fn floor_label(self, floor: i16) -> String {
        if floor < 0 {
            return match floor {
                -1 => "basement".into(),
                f => format!("basement {}", -i32::from(f)),
            };
        }
        if self == Self::Europe && floor == 0 {
            return "ground".into();
        }
        ordinal_word(self.level(floor))
    }

    /// The choices for a user picking a floor between `lowest` and
    /// `highest`, each with the FloorNumber it maps to.
    pub fn floor_choices(self, lowest: i16, highest: i16) -> Vec<(String, i16)> {
        (lowest..=highest)
            .map(|f| (self.floor_label(f), f))
            .collect()
    }
}

fn ordinal_word(n: i32) -> String {
    const WORDS: [&str; 10] = [
        "first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth",
        "tenth",
    ];
    match usize::try_from(n - 1).ok().and_then(|i| WORDS.get(i)) {
        Some(w) => (*w).into(),
        None => {
            let suffix = match (n % 10, n % 100) {
                (_, 11..=13) => "th",
                (1, _) => "st",
                (2, _) => "nd",
                (3, _) => "rd",
                _ => "th",
            };
            format!("{n}{suffix}")
        }
    }
}

/// The Common Area namespace (Standard Namespaces 15).
pub const COMMON_AREA_NAMESPACE: u8 = 0x10;

/// The Common Area tags in words, as a user would read them.
static COMMON_AREAS: &[(u8, &str)] = &[
    (0x00, "Aisle"),
    (0x01, "Attic"),
    (0x02, "Back door"),
    (0x03, "Back yard"),
    (0x04, "Balcony"),
    (0x05, "Ballroom"),
    (0x06, "Bathroom"),
    (0x07, "Bedroom"),
    (0x08, "Border"),
    (0x09, "Boxroom"),
    (0x0A, "Breakfast room"),
    (0x0B, "Carport"),
    (0x0C, "Cellar"),
    (0x0D, "Cloakroom"),
    (0x0E, "Closet"),
    (0x0F, "Conservatory"),
    (0x10, "Corridor"),
    (0x11, "Craft room"),
    (0x12, "Cupboard"),
    (0x13, "Deck"),
    (0x14, "Den"),
    (0x15, "Dining"),
    (0x16, "Drawing room"),
    (0x17, "Dressing room"),
    (0x18, "Driveway"),
    (0x19, "Elevator"),
    (0x1A, "Ensuite"),
    (0x1B, "Entrance"),
    (0x1C, "Entryway"),
    (0x1D, "Family room"),
    (0x1E, "Foyer"),
    (0x1F, "Front door"),
    (0x20, "Front yard"),
    (0x21, "Game room"),
    (0x22, "Garage"),
    (0x23, "Garage door"),
    (0x24, "Garden"),
    (0x25, "Garden door"),
    (0x26, "Guest bathroom"),
    (0x27, "Guest bedroom"),
    (0x29, "Guest room"),
    (0x2A, "Gym"),
    (0x2B, "Hallway"),
    (0x2C, "Hearth room"),
    (0x2D, "Kids room"),
    (0x2E, "Kids bedroom"),
    (0x2F, "Kitchen"),
    (0x31, "Laundry room"),
    (0x32, "Lawn"),
    (0x33, "Library"),
    (0x34, "Living room"),
    (0x35, "Lounge"),
    (0x36, "Media/TV room"),
    (0x37, "Mud room"),
    (0x38, "Music room"),
    (0x39, "Nursery"),
    (0x3A, "Office"),
    (0x3B, "Outdoor kitchen"),
    (0x3C, "Outside"),
    (0x3D, "Pantry"),
    (0x3E, "Parking lot"),
    (0x3F, "Parlor"),
    (0x40, "Patio"),
    (0x41, "Play room"),
    (0x42, "Pool room"),
    (0x43, "Porch"),
    (0x44, "Primary bathroom"),
    (0x45, "Primary bedroom"),
    (0x46, "Ramp"),
    (0x47, "Reception room"),
    (0x48, "Recreation room"),
    (0x4A, "Roof"),
    (0x4B, "Sauna"),
    (0x4C, "Scullery"),
    (0x4D, "Sewing room"),
    (0x4E, "Shed"),
    (0x4F, "Side door"),
    (0x50, "Side yard"),
    (0x51, "Sitting room"),
    (0x52, "Snug"),
    (0x53, "Spa"),
    (0x54, "Staircase"),
    (0x55, "Steam room"),
    (0x56, "Storage room"),
    (0x57, "Studio"),
    (0x58, "Study"),
    (0x59, "Sun room"),
    (0x5A, "Swimming pool"),
    (0x5B, "Terrace"),
    (0x5C, "Utility room"),
    (0x5D, "Ward"),
    (0x5E, "Workshop"),
    (0x5F, "Toilet"),
];

/// A Common Area tag in words.
pub fn area_name(tag: u8) -> Option<&'static str> {
    COMMON_AREAS
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, n)| *n)
}

/// The name a client shows for a location: the user's own name if there
/// is one, else one put together from the area type and floor, never an
/// opaque identifier (CORE-7.19.2.49-003). `None` when nothing is known
/// to name it by.
pub fn location_name(
    user_name: Option<&str>,
    area_type: Option<u8>,
    floor: Option<i16>,
    region: Region,
) -> Option<String> {
    if let Some(n) = user_name.map(str::trim).filter(|n| !n.is_empty()) {
        return Some(n.to_owned());
    }
    let area = area_type.and_then(area_name);
    let floor = floor.map(|f| match region.floor_label(f) {
        l if l.starts_with("basement") => l,
        l => format!("{l} floor"),
    });
    match (area, floor) {
        (Some(a), Some(f)) => Some(format!("{a}, {f}")),
        (Some(a), None) => Some(a.to_owned()),
        (None, Some(f)) => {
            let mut c = f.chars();
            c.next()
                .map(|h| h.to_uppercase().collect::<String>() + c.as_str())
        }
        (None, None) => None,
    }
}

/// The Identified Object namespace (Standard Namespaces 28).
pub mod identified_object {
    /// Namespace ID.
    pub const NAMESPACE: u8 = 0x49;
    #[allow(missing_docs)]
    pub const UNKNOWN: u8 = 0x00;
    #[allow(missing_docs)]
    pub const ADULT: u8 = 0x01;
    #[allow(missing_docs)]
    pub const CHILD: u8 = 0x02;
    #[allow(missing_docs)]
    pub const PERSON: u8 = 0x03;
    #[allow(missing_docs)]
    pub const RVC: u8 = 0x04;
    #[allow(missing_docs)]
    pub const PET: u8 = 0x05;
    #[allow(missing_docs)]
    pub const DOG: u8 = 0x06;
    #[allow(missing_docs)]
    pub const CAT: u8 = 0x07;
    #[allow(missing_docs)]
    pub const ANIMAL: u8 = 0x08;
    #[allow(missing_docs)]
    pub const CAR: u8 = 0x09;
    #[allow(missing_docs)]
    pub const VEHICLE: u8 = 0x0A;
    #[allow(missing_docs)]
    pub const PACKAGE: u8 = 0x0B;
    #[allow(missing_docs)]
    pub const CLOTHES: u8 = 0x0C;

    /// The more general tag a specific one falls under: a dog or cat is a
    /// pet, a pet an animal; an adult or child a person; a car a vehicle.
    pub fn broader(tag: u8) -> Option<u8> {
        match tag {
            DOG | CAT => Some(PET),
            PET => Some(ANIMAL),
            ADULT | CHILD => Some(PERSON),
            CAR => Some(VEHICLE),
            _ => None,
        }
    }

    /// What a client that knows only the tags in `known` takes `tag` for:
    /// the tag itself if known, else the nearest broader tag it knows
    /// (NS-28-002, NS-28-004), else Unknown.
    pub fn recognize(tag: u8, known: &[u8]) -> u8 {
        let mut t = Some(tag);
        while let Some(x) = t {
            if known.contains(&x) {
                return x;
            }
            t = broader(x);
        }
        UNKNOWN
    }
}
