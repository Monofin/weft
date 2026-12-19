//! Semantic tags as a client uses them (Core 9.5.6.5): names for the
//! tags of the standard namespaces (Matter Standard Namespaces, 1.6.1),
//! text for the user from an endpoint's TagList, and finding the
//! endpoint that carries a given tag.

use weft_im::model::common::SemanticTag;

pub use crate::heuristics::tags as from_value;

/// The Common Position namespace.
pub const COMMON_POSITION: u8 = 0x08;
/// The Switches namespace.
pub const SWITCHES: u8 = 0x43;

/// One standard namespace: its ID, name, and the names of its tags,
/// each at the index of its tag ID (every namespace numbers its tags from
/// zero without gaps).
struct Namespace {
    id: u8,
    name: &'static str,
    tags: &'static [&'static str],
}

/// The name of a standard namespace, e.g. "Common Position".
pub fn namespace_name(namespace: u8) -> Option<&'static str> {
    NAMESPACES
        .iter()
        .find(|n| n.id == namespace)
        .map(|n| n.name)
}

/// The name of a standard tag as the namespace lists it, e.g. "Left" or
/// "FrontDoor". Tags marked deprecated keep the name they had, since an
/// older server can still send them.
pub fn tag_name(namespace: u8, tag: u8) -> Option<&'static str> {
    NAMESPACES
        .iter()
        .find(|n| n.id == namespace)?
        .tags
        .get(usize::from(tag))
        .copied()
}

/// A name written as joined capitalised words, split for display: "Front
/// Door", "AC Phase 1".
pub fn words(name: &str) -> String {
    let c: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, ch) in c.iter().enumerate() {
        if i > 0 {
            let prev = c[i - 1];
            let next_lower = c.get(i + 1).is_some_and(|n| n.is_lowercase());
            let boundary = (ch.is_uppercase() && (prev.is_lowercase() || prev.is_ascii_digit()))
                || (ch.is_uppercase() && prev.is_uppercase() && next_lower)
                || (ch.is_ascii_digit() && !prev.is_ascii_digit());
            if boundary {
                out.push(' ');
            }
        }
        out.push(*ch);
    }
    out
}

/// What to show the user for one tag. A label the server gave comes
/// first, since it says the most about this endpoint; a standard tag
/// otherwise reads by its name; a manufacturer tag without a label, or a
/// tag this table does not know, reads as its numbers.
pub fn describe(t: &SemanticTag) -> String {
    if let Some(Some(l)) = &t.label {
        return l.clone();
    }
    match t.mfg_code {
        None => match tag_name(t.namespace, t.tag) {
            Some(n) => words(n),
            None => format!("{:02X}:{:02X}", t.namespace, t.tag),
        },
        Some(m) => format!("{m:04X}:{:02X}:{:02X}", t.namespace, t.tag),
    }
}

/// The text of an endpoint's whole TagList, in its order: what tells the
/// user one sibling endpoint from another.
pub fn describe_all(tags: &[SemanticTag]) -> String {
    tags.iter().map(describe).collect::<Vec<_>>().join(", ")
}

/// Whether a TagList carries the standard tag `tag` of `namespace`.
pub fn has(tags: &[SemanticTag], namespace: u8, tag: u8) -> bool {
    tags.iter()
        .any(|t| t.mfg_code.is_none() && t.namespace == namespace && t.tag == tag)
}

/// The endpoints, among siblings, whose TagList carries the standard tag
/// `tag` of `namespace`: which endpoint is the left button, the freezer,
/// the import meter.
pub fn endpoints_with(endpoints: &[(u16, Vec<SemanticTag>)], namespace: u8, tag: u8) -> Vec<u16> {
    endpoints
        .iter()
        .filter(|(_, t)| has(t, namespace, tag))
        .map(|(e, _)| *e)
        .collect()
}

/// The endpoints, among siblings, whose TagList carries every one of the
/// standard tags given (namespace, tag), such as Position Left together
/// with Switches Up.
pub fn endpoints_with_all(endpoints: &[(u16, Vec<SemanticTag>)], wanted: &[(u8, u8)]) -> Vec<u16> {
    endpoints
        .iter()
        .filter(|(_, t)| wanted.iter().all(|(n, g)| has(t, *n, *g)))
        .map(|(e, _)| *e)
        .collect()
}

// The tag names of the Matter Standard Namespaces document, by namespace
// ID.
static NAMESPACES: &[Namespace] = &[
    Namespace {
        id: 0x01,
        name: "Common Closure",
        tags: &["Opening", "Closing", "Stop"],
    },
    Namespace {
        id: 0x02,
        name: "Common Compass Direction",
        tags: &[
            "Northward",
            "NorthEastward",
            "Eastward",
            "SouthEastward",
            "Southward",
            "SouthWestward",
            "Westward",
            "NorthWestward",
        ],
    },
    Namespace {
        id: 0x03,
        name: "Common Compass Location",
        tags: &[
            "North",
            "NorthEast",
            "East",
            "SouthEast",
            "South",
            "SouthWest",
            "West",
            "NorthWest",
        ],
    },
    Namespace {
        id: 0x04,
        name: "Common Direction",
        tags: &[
            "Upward",
            "Downward",
            "Leftward",
            "Rightward",
            "Forward",
            "Backward",
        ],
    },
    Namespace {
        id: 0x05,
        name: "Common Level",
        tags: &["Low", "Medium", "High"],
    },
    Namespace {
        id: 0x06,
        name: "Common Location",
        tags: &["Indoor", "Outdoor", "Inside", "Outside", "Zone"],
    },
    Namespace {
        id: 0x07,
        name: "Common Number",
        tags: &[
            "Zero",
            "One",
            "Two",
            "Three",
            "Four",
            "Five",
            "Six",
            "Seven",
            "Eight",
            "Nine",
            "Ten",
            "Eleven",
            "Twelve",
            "Thirteen",
            "Fourteen",
            "Fifteen",
            "Sixteen",
            "Seventeen",
            "Eighteen",
            "Nineteen",
            "Twenty",
            "TwentyOne",
            "TwentyTwo",
            "TwentyThree",
            "TwentyFour",
            "TwentyFive",
            "TwentySix",
            "TwentySeven",
            "TwentyEight",
            "TwentyNine",
            "Thirty",
        ],
    },
    Namespace {
        id: 0x08,
        name: "Common Position",
        tags: &["Left", "Right", "Top", "Bottom", "Middle", "Row", "Column"],
    },
    Namespace {
        id: 0x0A,
        name: "Electrical Measurement",
        tags: &["DC", "AC", "ACPhase1", "ACPhase2", "ACPhase3"],
    },
    Namespace {
        id: 0x0B,
        name: "Commodity Tariff Chronology",
        tags: &["Current", "Previous", "Upcoming"],
    },
    Namespace {
        id: 0x0D,
        name: "Commodity Tariff Commodity",
        tags: &["ElectricalEnergy"],
    },
    Namespace {
        id: 0x0E,
        name: "Laundry",
        tags: &["Normal", "LightDry", "ExtraDry", "NoDry"],
    },
    Namespace {
        id: 0x0F,
        name: "Power Source",
        tags: &["Unknown", "Grid", "Solar", "Battery", "EV"],
    },
    Namespace {
        id: 0x10,
        name: "Common Area",
        tags: &[
            "Aisle",
            "Attic",
            "BackDoor",
            "BackYard",
            "Balcony",
            "Ballroom",
            "Bathroom",
            "Bedroom",
            "Border",
            "Boxroom",
            "BreakfastRoom",
            "Carport",
            "Cellar",
            "Cloakroom",
            "Closet",
            "Conservatory",
            "Corridor",
            "CraftRoom",
            "Cupboard",
            "Deck",
            "Den",
            "Dining",
            "DrawingRoom",
            "DressingRoom",
            "Driveway",
            "Elevator",
            "Ensuite",
            "Entrance",
            "Entryway",
            "FamilyRoom",
            "Foyer",
            "FrontDoor",
            "FrontYard",
            "GameRoom",
            "Garage",
            "GarageDoor",
            "Garden",
            "GardenDoor",
            "GuestBathroom",
            "GuestBedroom",
            "GuestRestroom",
            "GuestRoom",
            "Gym",
            "Hallway",
            "HearthRoom",
            "KidsRoom",
            "KidsBedroom",
            "Kitchen",
            "Larder",
            "LaundryRoom",
            "Lawn",
            "Library",
            "LivingRoom",
            "Lounge",
            "MediaTvRoom",
            "MudRoom",
            "MusicRoom",
            "Nursery",
            "Office",
            "OutdoorKitchen",
            "Outside",
            "Pantry",
            "ParkingLot",
            "Parlor",
            "Patio",
            "PlayRoom",
            "PoolRoom",
            "Porch",
            "PrimaryBathroom",
            "PrimaryBedroom",
            "Ramp",
            "ReceptionRoom",
            "RecreationRoom",
            "Restroom",
            "Roof",
            "Sauna",
            "Scullery",
            "SewingRoom",
            "Shed",
            "SideDoor",
            "SideYard",
            "SittingRoom",
            "Snug",
            "Spa",
            "Staircase",
            "SteamRoom",
            "StorageRoom",
            "Studio",
            "Study",
            "SunRoom",
            "SwimmingPool",
            "Terrace",
            "UtilityRoom",
            "Ward",
            "Workshop",
            "Toilet",
        ],
    },
    Namespace {
        id: 0x11,
        name: "Common Landmark",
        tags: &[
            "AirConditioner",
            "AirPurifier",
            "BackDoor",
            "BarStool",
            "BathMat",
            "Bathtub",
            "Bed",
            "Bookshelf",
            "Chair",
            "ChristmasTree",
            "CoatRack",
            "CoffeeTable",
            "CookingRange",
            "Couch",
            "Countertop",
            "Cradle",
            "Crib",
            "Desk",
            "DiningTable",
            "Dishwasher",
            "Door",
            "Dresser",
            "LaundryDryer",
            "Fan",
            "Fireplace",
            "Freezer",
            "FrontDoor",
            "HighChair",
            "KitchenIsland",
            "Lamp",
            "LitterBox",
            "Mirror",
            "Nightstand",
            "Oven",
            "PetBed",
            "PetBowl",
            "PetCrate",
            "Refrigerator",
            "ScratchingPost",
            "ShoeRack",
            "Shower",
            "SideDoor",
            "Sink",
            "Sofa",
            "Stove",
            "Table",
            "Toilet",
            "TrashCan",
            "LaundryWasher",
            "Window",
            "WineCooler",
        ],
    },
    Namespace {
        id: 0x12,
        name: "Common Relative Position",
        tags: &[
            "Under", "NextTo", "Around", "On", "Above", "FrontOf", "Behind",
        ],
    },
    Namespace {
        id: 0x13,
        name: "Commodity Tariff Flow",
        tags: &["Import", "Export"],
    },
    Namespace {
        id: 0x41,
        name: "Refrigerator",
        tags: &["Refrigerator", "Freezer"],
    },
    Namespace {
        id: 0x42,
        name: "Room Air Conditioner",
        tags: &["Evaporator", "Condenser"],
    },
    Namespace {
        id: 0x43,
        name: "Switches",
        tags: &[
            "On",
            "Off",
            "Toggle",
            "Up",
            "Down",
            "Next",
            "Previous",
            "EnterOkSelect",
            "Custom",
            "Open",
            "Close",
            "Stop",
        ],
    },
    Namespace {
        id: 0x44,
        name: "Closure",
        tags: &[
            "Covering",
            "Window",
            "Barrier",
            "Cabinet",
            "Gate",
            "GarageDoor",
            "Door",
        ],
    },
    Namespace {
        id: 0x45,
        name: "Closure Panel",
        tags: &["Lift", "Tilt", "Sliding", "Rotate"],
    },
    Namespace {
        id: 0x46,
        name: "Closure Covering",
        tags: &["Blind", "Awning", "Shutter", "Venetian", "Curtain"],
    },
    Namespace {
        id: 0x47,
        name: "Closure Window",
        tags: &["Roof", "Facade"],
    },
    Namespace {
        id: 0x48,
        name: "Closure Cabinet",
        tags: &["CabinetDoor", "Drawer", "Flap"],
    },
    Namespace {
        id: 0x49,
        name: "Identified Object",
        tags: &[
            "Unknown", "Adult", "Child", "Person", "RVC", "Pet", "Dog", "Cat", "Animal", "Car",
            "Vehicle", "Package", "Clothes",
        ],
    },
    Namespace {
        id: 0x4A,
        name: "Identified Sound",
        tags: &[
            "Unknown",
            "ObjectFall",
            "Snoring",
            "Coughing",
            "Barking",
            "Shattering",
            "BabyCrying",
            "UtilityAlarm",
            "UrgentShouting",
            "Doorbell",
            "Knocking",
            "UrgentSiren",
            "FaucetRunning",
            "KettleBoiling",
            "FanDryer",
            "Clapping",
            "FingerSnapping",
            "Meowing",
            "Laughing",
            "GlassBreaking",
            "DoorKnocking",
            "PersonTalking",
        ],
    },
    Namespace {
        id: 0x4B,
        name: "Identified Human Activity",
        tags: &[
            "Unknown",
            "Fall",
            "Sleeping",
            "Walking",
            "Workout",
            "Sitting",
            "Standing",
            "Dancing",
            "PackageDelivery",
            "PackageRetrieval",
        ],
    },
];
