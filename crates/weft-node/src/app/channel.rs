//! The Channel cluster (App 6.6): the channels a video player or content
//! app can tune to (ChannelList), a reference to its lineup (LineupInfo),
//! the channel tuned to, an electronic program guide (ElectronicGuide)
//! and recording (RecordProgram).
//!
//! With ChannelList the node runs the channel commands itself: it matches
//! ChangeChannel's string against the list, finds the channel of
//! ChangeChannelByNumber, counts SkipChannel's steps round the list, sets
//! CurrentChannel and hands the channel to tune to the application as an
//! [`Effect::Channel`](super::Effect::Channel). A device that follows its
//! thing's reports leaves CurrentChannel to the thing's report.
//!
//! What the node cannot know is the application's to answer, as a
//! [`DeviceCommand`](super::DeviceCommand): the channel commands without
//! a list, GetProgramGuide (answered with
//! [`crate::runtime::Node::complete_command_response`] and
//! [`program_guide_response`]), RecordProgram and CancelRecordProgram.

use weft_im::Status;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{
    AttributeDef, Classification, ClusterDef, CommandDef, FeatureDef, InstanceConfig, Response,
};
use weft_im::model::types::{Bit, Constraint, DataType, Field, Kind, StructDef, t};
use weft_tlv::{Element, Value};

use super::content_launcher::{ADDITIONAL_INFOS, AdditionalInfo};
use super::{Call, Effect, Out, Part, ctx, status};
use crate::clusters::{enum8, ev, f, octstr, string};

/// Cluster ID.
pub const ID: u32 = 0x0504;
/// ClusterRevision (App 6.6.1).
pub const REVISION: u16 = 2;

/// Feature bits (App 6.6.4).
pub mod feature {
    /// ChannelList (CL).
    pub const CHANNEL_LIST: u32 = 1 << 0;
    /// LineupInfo (LI).
    pub const LINEUP_INFO: u32 = 1 << 1;
    /// ElectronicGuide (EG).
    pub const ELECTRONIC_GUIDE: u32 = 1 << 2;
    /// RecordProgram (RP).
    pub const RECORD_PROGRAM: u32 = 1 << 3;
}

/// Attribute IDs (App 6.6.6).
pub mod attr {
    #![allow(missing_docs)]
    pub const CHANNEL_LIST: u32 = 0x0000;
    pub const LINEUP: u32 = 0x0001;
    pub const CURRENT_CHANNEL: u32 = 0x0002;
}

/// Command IDs (App 6.6.7).
pub mod cmd {
    #![allow(missing_docs)]
    pub const CHANGE_CHANNEL: u32 = 0x00;
    pub const CHANGE_CHANNEL_RESPONSE: u32 = 0x01;
    pub const CHANGE_CHANNEL_BY_NUMBER: u32 = 0x02;
    pub const SKIP_CHANNEL: u32 = 0x03;
    pub const GET_PROGRAM_GUIDE: u32 = 0x04;
    pub const PROGRAM_GUIDE_RESPONSE: u32 = 0x05;
    pub const RECORD_PROGRAM: u32 = 0x06;
    pub const CANCEL_RECORD_PROGRAM: u32 = 0x07;
}

/// RecordingFlagBitmap bits (App 6.6.5.1).
pub mod recording {
    /// Scheduled for recording.
    pub const SCHEDULED: u8 = 1 << 0;
    /// The series is scheduled for recording.
    pub const RECORD_SERIES: u8 = 1 << 1;
    /// Recorded and ready to play.
    pub const RECORDED: u8 = 1 << 2;
}

/// StatusEnum of ChangeChannelResponse (App 6.6.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChangeStatus {
    /// Tuned.
    Success = 0,
    /// More than one channel matched equally.
    MultipleMatches = 1,
    /// No channel matched.
    NoMatches = 2,
}

/// ChannelTypeEnum (App 6.6.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelType {
    /// From a satellite provider.
    Satellite = 0,
    /// From a cable provider.
    Cable = 1,
    /// Over the air.
    Terrestrial = 2,
    /// Over the top.
    Ott = 3,
}

impl ChannelType {
    fn from_u64(v: u64) -> Option<Self> {
        Some(match v {
            0 => Self::Satellite,
            1 => Self::Cable,
            2 => Self::Terrestrial,
            3 => Self::Ott,
            _ => return None,
        })
    }
}

/// A channel of a lineup (ChannelInfoStruct, App 6.6.5.5). Channels with
/// no number (over the top, say) have 0 for both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelInfo {
    /// MajorNumber.
    pub major: u16,
    /// MinorNumber.
    pub minor: u16,
    /// Name.
    pub name: Option<String>,
    /// CallSign.
    pub call_sign: Option<String>,
    /// AffiliateCallSign.
    pub affiliate_call_sign: Option<String>,
    /// Identifier.
    pub identifier: Option<String>,
    /// Type.
    pub channel_type: Option<ChannelType>,
}

impl ChannelInfo {
    /// A channel with a number and nothing else.
    pub fn number(major: u16, minor: u16) -> Self {
        Self {
            major,
            minor,
            ..Self::default()
        }
    }

    /// The same, with a name.
    pub fn named(mut self, name: &str) -> Self {
        self.name = Some(name.into());
        self
    }

    /// The value as sent.
    pub fn encode(&self) -> Value {
        let mut v = vec![
            ctx(0, Value::Unsigned(self.major.into())),
            ctx(1, Value::Unsigned(self.minor.into())),
        ];
        for (tag, s) in [
            (2, &self.name),
            (3, &self.call_sign),
            (4, &self.affiliate_call_sign),
            (5, &self.identifier),
        ] {
            if let Some(s) = s {
                v.push(ctx(tag, Value::Utf8(s.clone())));
            }
        }
        if let Some(t) = self.channel_type {
            v.push(ctx(6, Value::Unsigned(t as u64)));
        }
        Value::Structure(v)
    }

    /// A channel as received; `None` when it does not fit the struct.
    pub fn decode(v: &Value) -> Option<Self> {
        let s = |tag| match crate::fields::get(v, tag) {
            None => Some(None),
            Some(Value::Utf8(s)) => Some(Some(s.clone())),
            Some(_) => None,
        };
        let channel_type = match crate::fields::get(v, 6) {
            None => None,
            Some(t) => Some(super::uint(t).and_then(ChannelType::from_u64)?),
        };
        Some(Self {
            major: u16::try_from(crate::fields::uint(v, 0)?).ok()?,
            minor: u16::try_from(crate::fields::uint(v, 1)?).ok()?,
            name: s(2)?,
            call_sign: s(3)?,
            affiliate_call_sign: s(4)?,
            identifier: s(5)?,
            channel_type,
        })
    }
}

/// A reference to a lineup in an outside source (LineupInfoStruct, App
/// 6.6.5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineupInfo {
    /// OperatorName.
    pub operator_name: String,
    /// LineupName.
    pub lineup_name: Option<String>,
    /// PostalCode.
    pub postal_code: Option<String>,
    /// LineupInfoType: 0 (MSO) is the only one defined.
    pub lineup_info_type: u8,
}

impl LineupInfo {
    fn encode(&self) -> Value {
        let mut v = vec![ctx(0, Value::Utf8(self.operator_name.clone()))];
        if let Some(s) = &self.lineup_name {
            v.push(ctx(1, Value::Utf8(s.clone())));
        }
        if let Some(s) = &self.postal_code {
            v.push(ctx(2, Value::Utf8(s.clone())));
        }
        v.push(ctx(3, Value::Unsigned(self.lineup_info_type.into())));
        Value::Structure(v)
    }

    fn decode(v: &Value) -> Option<Self> {
        let s = |tag| match crate::fields::get(v, tag) {
            None => Some(None),
            Some(Value::Utf8(s)) => Some(Some(s.clone())),
            Some(_) => None,
        };
        Some(Self {
            operator_name: crate::fields::string(v, 0)?.into(),
            lineup_name: s(1)?,
            postal_code: s(2)?,
            lineup_info_type: u8::try_from(crate::fields::uint(v, 3)?)
                .ok()
                .filter(|t| *t == 0)?,
        })
    }
}

/// What the thing is to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Tune to this channel of the list.
    Tune(ChannelInfo),
}

/// A page token (PageTokenStruct, App 6.6.5.11).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageToken {
    /// Limit: entries per page.
    pub limit: Option<u16>,
    /// After: the cursor the page starts after.
    pub after: Option<String>,
    /// Before: the cursor the page ends before.
    pub before: Option<String>,
}

impl PageToken {
    fn encode(&self) -> Option<Value> {
        let mut v = Vec::new();
        if let Some(l) = self.limit {
            v.push(ctx(0, Value::Unsigned(l.into())));
        }
        for (tag, s) in [(1, &self.after), (2, &self.before)] {
            if let Some(s) = s {
                (s.len() <= 8192).then_some(())?;
                v.push(ctx(tag, Value::Utf8(s.clone())));
            }
        }
        Some(Value::Structure(v))
    }
}

/// A program's series (SeriesInfoStruct, App 6.6.5.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesInfo {
    /// Season.
    pub season: String,
    /// Episode.
    pub episode: String,
}

/// A program in the guide (ProgramStruct, App 6.6.5.7). Lists of
/// categories and cast are (category, subcategory) and (name, role)
/// pairs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Program {
    /// Identifier, unique across channels.
    pub identifier: String,
    /// Channel.
    pub channel: ChannelInfo,
    /// StartTime, in epoch-s.
    pub start: u32,
    /// EndTime, in epoch-s: after the start.
    pub end: u32,
    /// Title.
    pub title: String,
    /// Subtitle.
    pub subtitle: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// AudioLanguages: language tags.
    pub audio_languages: Option<Vec<String>>,
    /// Ratings.
    pub ratings: Option<Vec<String>>,
    /// ThumbnailUrl: https.
    pub thumbnail_url: Option<String>,
    /// PosterArtUrl: https.
    pub poster_art_url: Option<String>,
    /// DvbiUrl: https.
    pub dvbi_url: Option<String>,
    /// ReleaseDate: ISO 8601, with the year.
    pub release_date: Option<String>,
    /// ParentalGuidanceText.
    pub parental_guidance_text: Option<String>,
    /// RecordingFlag (RecordProgram only).
    pub recording_flag: Option<u8>,
    /// SeriesInfo; `Some(None)` sends null.
    pub series_info: Option<Option<SeriesInfo>>,
    /// CategoryList.
    pub categories: Option<Vec<(String, Option<String>)>>,
    /// CastList.
    pub cast: Option<Vec<(String, String)>>,
    /// ExternalIDList.
    pub external_ids: Option<Vec<AdditionalInfo>>,
}

/// An ISO 8601 date starts with its year: four digits, or more with a
/// sign.
fn has_year(d: &str) -> bool {
    let digits = d.trim_start_matches(['+', '-']);
    let signed = digits.len() < d.len();
    let n = digits.bytes().take_while(u8::is_ascii_digit).count();
    if signed { n >= 4 } else { n == 4 }
}

fn https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        && url.len() > 8
}

fn strings(list: &[String]) -> Value {
    Value::Array(
        list.iter()
            .map(|s| Element::anonymous(Value::Utf8(s.clone())))
            .collect(),
    )
}

impl Program {
    /// The value as sent; `None` when a field breaks its constraints (an
    /// end not after the start, a URL that is not https, a string or
    /// list too long, a recording flag with undefined bits).
    pub fn encode(&self) -> Option<Value> {
        let max = |s: &Option<String>, n: usize| s.as_ref().is_none_or(|s| s.len() <= n);
        let url = |s: &Option<String>| s.as_ref().is_none_or(|s| s.len() <= 8192 && https(s));
        let ok = self.identifier.len() <= 255
            && self.end > self.start
            && self.title.len() <= 255
            && max(&self.subtitle, 255)
            && max(&self.description, 8192)
            && self
                .audio_languages
                .as_ref()
                .is_none_or(|l| l.len() <= 10 && l.iter().all(|s| s.len() <= 50))
            && self.ratings.as_ref().is_none_or(|l| l.len() <= 255)
            && url(&self.thumbnail_url)
            && url(&self.poster_art_url)
            && url(&self.dvbi_url)
            && self
                .release_date
                .as_ref()
                .is_none_or(|d| d.len() <= 30 && has_year(d))
            && max(&self.parental_guidance_text, 255)
            && self.recording_flag.is_none_or(|b| b & !0x07 == 0)
            && self.series_info.as_ref().is_none_or(|s| {
                s.as_ref()
                    .is_none_or(|s| s.season.len() <= 256 && s.episode.len() <= 256)
            })
            && self.categories.as_ref().is_none_or(|l| {
                l.len() <= 255
                    && l.iter()
                        .all(|(c, s)| c.len() <= 256 && s.as_ref().is_none_or(|s| s.len() <= 256))
            })
            && self.cast.as_ref().is_none_or(|l| {
                l.len() <= 255 && l.iter().all(|(n, r)| n.len() <= 256 && r.len() <= 256)
            })
            && self
                .external_ids
                .as_ref()
                .is_none_or(|l| l.len() <= 255 && l.iter().all(AdditionalInfo::fits));
        if !ok {
            return None;
        }
        let mut v = vec![
            ctx(0, Value::Utf8(self.identifier.clone())),
            ctx(1, self.channel.encode()),
            ctx(2, Value::Unsigned(self.start.into())),
            ctx(3, Value::Unsigned(self.end.into())),
            ctx(4, Value::Utf8(self.title.clone())),
        ];
        let text = |v: &mut Vec<Element>, tag, s: &Option<String>| {
            if let Some(s) = s {
                v.push(ctx(tag, Value::Utf8(s.clone())));
            }
        };
        text(&mut v, 5, &self.subtitle);
        text(&mut v, 6, &self.description);
        if let Some(l) = &self.audio_languages {
            v.push(ctx(7, strings(l)));
        }
        if let Some(l) = &self.ratings {
            v.push(ctx(8, strings(l)));
        }
        text(&mut v, 9, &self.thumbnail_url);
        text(&mut v, 10, &self.poster_art_url);
        text(&mut v, 11, &self.dvbi_url);
        text(&mut v, 12, &self.release_date);
        text(&mut v, 13, &self.parental_guidance_text);
        if let Some(b) = self.recording_flag {
            v.push(ctx(14, Value::Unsigned(b.into())));
        }
        if let Some(s) = &self.series_info {
            v.push(ctx(
                15,
                s.as_ref().map_or(Value::Null, |s| {
                    Value::Structure(vec![
                        ctx(0, Value::Utf8(s.season.clone())),
                        ctx(1, Value::Utf8(s.episode.clone())),
                    ])
                }),
            ));
        }
        if let Some(l) = &self.categories {
            v.push(ctx(
                16,
                Value::Array(
                    l.iter()
                        .map(|(c, s)| {
                            let mut e = vec![ctx(0, Value::Utf8(c.clone()))];
                            if let Some(s) = s {
                                e.push(ctx(1, Value::Utf8(s.clone())));
                            }
                            Element::anonymous(Value::Structure(e))
                        })
                        .collect(),
                ),
            ));
        }
        if let Some(l) = &self.cast {
            v.push(ctx(
                17,
                Value::Array(
                    l.iter()
                        .map(|(n, r)| {
                            Element::anonymous(Value::Structure(vec![
                                ctx(0, Value::Utf8(n.clone())),
                                ctx(1, Value::Utf8(r.clone())),
                            ]))
                        })
                        .collect(),
                ),
            ));
        }
        if let Some(l) = &self.external_ids {
            v.push(ctx(18, AdditionalInfo::encode_list(l)));
        }
        Some(Value::Structure(v))
    }
}

/// The fields of a ChangeChannelResponse.
pub fn change_channel_response(status: ChangeStatus, data: Option<&str>) -> Value {
    let mut v = vec![ctx(0, Value::Unsigned(status as u64))];
    if let Some(d) = data {
        v.push(ctx(1, Value::Utf8(d.into())));
    }
    Value::Structure(v)
}

/// The fields of a ProgramGuideResponse: the tokens of the pages before
/// and after this one (absent for the first or last page; `Some(None)`
/// sends null) and the programs; `features` is the instance's
/// FeatureMap. `None` when a program or token breaks its constraints,
/// when two programs share an identifier, or when a program's
/// RecordingFlag is missing with RecordProgram or present without it.
pub fn program_guide_response(
    previous: Option<Option<PageToken>>,
    next: Option<Option<PageToken>>,
    programs: &[Program],
    features: u32,
) -> Option<Value> {
    let record = features & feature::RECORD_PROGRAM != 0;
    if programs
        .iter()
        .any(|p| p.recording_flag.is_some() != record)
    {
        return None;
    }
    let mut ids = std::collections::BTreeSet::new();
    if !programs.iter().all(|p| ids.insert(p.identifier.as_str())) {
        return None;
    }
    let mut paging = Vec::new();
    for (tag, token) in [(0, previous), (1, next)] {
        match token {
            None => {}
            Some(None) => paging.push(ctx(tag, Value::Null)),
            Some(Some(t)) => paging.push(ctx(tag, t.encode()?)),
        }
    }
    let list = programs
        .iter()
        .map(|p| p.encode().map(Element::anonymous))
        .collect::<Option<Vec<_>>>()?;
    Some(Value::Structure(vec![
        ctx(0, Value::Structure(paging)),
        ctx(1, Value::Array(list)),
    ]))
}

// ----- definitions -----------------------------------------------------------

static FEATURES: [FeatureDef; 4] = [
    FeatureDef {
        bit: 0,
        code: "CL",
        name: "ChannelList",
        conformance: "O",
    },
    FeatureDef {
        bit: 1,
        code: "LI",
        name: "LineupInfo",
        conformance: "O",
    },
    FeatureDef {
        bit: 2,
        code: "EG",
        name: "ElectronicGuide",
        conformance: "O",
    },
    FeatureDef {
        bit: 3,
        code: "RP",
        name: "RecordProgram",
        conformance: "O",
    },
];

static RECORDING_BITS: [Bit; 3] = [
    Bit {
        bit: 0,
        width: 1,
        name: "Scheduled",
        conformance: "M",
    },
    Bit {
        bit: 1,
        width: 1,
        name: "RecordSeries",
        conformance: "M",
    },
    Bit {
        bit: 2,
        width: 1,
        name: "Recorded",
        conformance: "M",
    },
];
static RECORDING: DataType = DataType {
    kind: Kind::Bitmap {
        bytes: 1,
        bits: &RECORDING_BITS,
    },
    nullable: false,
    constraint: Constraint::All,
};
static RECORDING_X: DataType = RECORDING.nullable();

static LINEUP_TYPE_VALUES: [weft_im::model::types::EnumValue; 1] = [ev(0, "MSO", "M")];
static LINEUP_TYPE: DataType = enum8(&LINEUP_TYPE_VALUES).constrained(Constraint::Desc);
static STATUS_VALUES: [weft_im::model::types::EnumValue; 3] = [
    ev(0, "Success", "M"),
    ev(1, "MultipleMatches", "M"),
    ev(2, "NoMatches", "M"),
];
static STATUS: DataType = enum8(&STATUS_VALUES).constrained(Constraint::Desc);
static TYPE_VALUES: [weft_im::model::types::EnumValue; 4] = [
    ev(0, "Satellite", "M"),
    ev(1, "Cable", "M"),
    ev(2, "Terrestrial", "M"),
    ev(3, "OTT", "M"),
];
static CHANNEL_TYPE: DataType = enum8(&TYPE_VALUES);

static CHANNEL_FIELDS: [Field; 7] = [
    f(0, "MajorNumber", &t::UINT16, "M"),
    f(1, "MinorNumber", &t::UINT16, "M"),
    f(2, "Name", &t::STRING, "O"),
    f(3, "CallSign", &t::STRING, "O"),
    f(4, "AffiliateCallSign", &t::STRING, "O"),
    f(5, "Identifier", &t::STRING, "O"),
    f(6, "Type", &CHANNEL_TYPE, "O"),
];
static CHANNEL_STRUCT: StructDef = StructDef {
    name: "ChannelInfoStruct",
    fields: &CHANNEL_FIELDS,
    fabric_scoped: false,
};
static CHANNEL: DataType = DataType {
    kind: Kind::Struct(&CHANNEL_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static CHANNEL_X: DataType = DataType {
    nullable: true,
    constraint: Constraint::Desc,
    ..CHANNEL
};
static CHANNELS: DataType = DataType {
    kind: Kind::List(&CHANNEL),
    nullable: false,
    constraint: Constraint::All,
};
static CHANNELS_255: DataType = CHANNELS.constrained(Constraint::Max(255));

static LINEUP_FIELDS: [Field; 4] = [
    f(0, "OperatorName", &t::STRING, "M"),
    f(1, "LineupName", &t::STRING, "O"),
    f(2, "PostalCode", &t::STRING, "O"),
    f(3, "LineupInfoType", &LINEUP_TYPE, "M"),
];
static LINEUP_STRUCT: StructDef = StructDef {
    name: "LineupInfoStruct",
    fields: &LINEUP_FIELDS,
    fabric_scoped: false,
};
static LINEUP_X: DataType = DataType {
    kind: Kind::Struct(&LINEUP_STRUCT),
    nullable: true,
    constraint: Constraint::Desc,
};

static S8192: DataType = string(8192);
static S256: DataType = string(256);
static S255: DataType = string(255);
static S50: DataType = string(50);
static S30: DataType = string(30);
static TOKEN_FIELDS: [Field; 3] = [
    f(0, "Limit", &t::UINT16, "O"),
    f(1, "After", &S8192, "O"),
    f(2, "Before", &S8192, "O"),
];
static TOKEN_STRUCT: StructDef = StructDef {
    name: "PageTokenStruct",
    fields: &TOKEN_FIELDS,
    fabric_scoped: false,
};
static TOKEN_X: DataType = DataType {
    kind: Kind::Struct(&TOKEN_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};
static PAGING_FIELDS: [Field; 2] = [
    f(0, "PreviousToken", &TOKEN_X, "O"),
    f(1, "NextToken", &TOKEN_X, "O"),
];
static PAGING_STRUCT: StructDef = StructDef {
    name: "ChannelPagingStruct",
    fields: &PAGING_FIELDS,
    fabric_scoped: false,
};
static PAGING: DataType = DataType {
    kind: Kind::Struct(&PAGING_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};

static SERIES_FIELDS: [Field; 2] = [f(0, "Season", &S256, "M"), f(1, "Episode", &S256, "M")];
static SERIES_STRUCT: StructDef = StructDef {
    name: "SeriesInfoStruct",
    fields: &SERIES_FIELDS,
    fabric_scoped: false,
};
static SERIES_X: DataType = DataType {
    kind: Kind::Struct(&SERIES_STRUCT),
    nullable: true,
    constraint: Constraint::All,
};
static CATEGORY_FIELDS: [Field; 2] = [
    f(0, "Category", &S256, "M"),
    f(1, "SubCategory", &S256, "O"),
];
static CATEGORY_STRUCT: StructDef = StructDef {
    name: "ProgramCategoryStruct",
    fields: &CATEGORY_FIELDS,
    fabric_scoped: false,
};
static CATEGORY: DataType = DataType {
    kind: Kind::Struct(&CATEGORY_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static CATEGORIES: DataType = DataType {
    kind: Kind::List(&CATEGORY),
    nullable: false,
    constraint: Constraint::Max(255),
};
static CAST_FIELDS: [Field; 2] = [f(0, "Name", &S256, "M"), f(1, "Role", &S256, "M")];
static CAST_STRUCT: StructDef = StructDef {
    name: "ProgramCastStruct",
    fields: &CAST_FIELDS,
    fabric_scoped: false,
};
static CAST: DataType = DataType {
    kind: Kind::Struct(&CAST_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static CASTS: DataType = DataType {
    kind: Kind::List(&CAST),
    nullable: false,
    constraint: Constraint::Max(255),
};
static LANGUAGES: DataType = DataType {
    kind: Kind::List(&S50),
    nullable: false,
    constraint: Constraint::Max(10),
};
static RATINGS: DataType = DataType {
    kind: Kind::List(&t::STRING),
    nullable: false,
    constraint: Constraint::Max(255),
};

static PROGRAM_FIELDS: [Field; 19] = [
    f(0, "Identifier", &S255, "M"),
    f(1, "Channel", &CHANNEL, "M"),
    f(2, "StartTime", &t::EPOCH_S, "M"),
    f(3, "EndTime", &t::EPOCH_S, "M"),
    f(4, "Title", &S255, "M"),
    f(5, "Subtitle", &S255, "O"),
    f(6, "Description", &S8192, "O"),
    f(7, "AudioLanguages", &LANGUAGES, "O"),
    f(8, "Ratings", &RATINGS, "O"),
    f(9, "ThumbnailUrl", &S8192, "O"),
    f(10, "PosterArtUrl", &S8192, "O"),
    f(11, "DvbiUrl", &S8192, "O"),
    f(12, "ReleaseDate", &S30, "O"),
    f(13, "ParentalGuidanceText", &S255, "O"),
    f(14, "RecordingFlag", &RECORDING, "RP"),
    f(15, "SeriesInfo", &SERIES_X, "O"),
    f(16, "CategoryList", &CATEGORIES, "O"),
    f(17, "CastList", &CASTS, "O"),
    f(18, "ExternalIDList", &ADDITIONAL_INFOS_255, "O"),
];
static PROGRAM_STRUCT: StructDef = StructDef {
    name: "ProgramStruct",
    fields: &PROGRAM_FIELDS,
    fabric_scoped: false,
};
static PROGRAM: DataType = DataType {
    kind: Kind::Struct(&PROGRAM_STRUCT),
    nullable: false,
    constraint: Constraint::All,
};
static PROGRAMS: DataType = DataType {
    kind: Kind::List(&PROGRAM),
    nullable: false,
    constraint: Constraint::All,
};
static ADDITIONAL_INFOS_255: DataType = ADDITIONAL_INFOS.constrained(Constraint::Max(255));
static DATA: DataType = octstr(Constraint::Max(8092));

static ATTRIBUTES: [AttributeDef; 3] = [
    AttributeDef::ro(attr::CHANNEL_LIST, "ChannelList", &CHANNELS, "CL"),
    AttributeDef::ro(attr::LINEUP, "Lineup", &LINEUP_X, "LI"),
    AttributeDef::ro(attr::CURRENT_CHANNEL, "CurrentChannel", &CHANNEL_X, "O"),
];

static CHANGE_FIELDS: [Field; 1] = [f(0, "Match", &t::STRING, "M")];
static CHANGE_RESPONSE_FIELDS: [Field; 2] =
    [f(0, "Status", &STATUS, "M"), f(1, "Data", &t::STRING, "O")];
static NUMBER_FIELDS: [Field; 2] = [
    f(0, "MajorNumber", &t::UINT16, "M"),
    f(1, "MinorNumber", &t::UINT16, "M"),
];
static SKIP_FIELDS: [Field; 1] = [f(0, "Count", &t::INT16, "M")];
static GUIDE_FIELDS: [Field; 7] = [
    f(0, "StartTime", &t::EPOCH_S, "M"),
    f(1, "EndTime", &t::EPOCH_S, "M"),
    f(2, "ChannelList", &CHANNELS_255, "O"),
    f(3, "PageToken", &TOKEN_X, "O"),
    f(5, "RecordingFlag", &RECORDING_X, "O"),
    f(6, "ExternalIDList", &ADDITIONAL_INFOS_255, "O"),
    f(7, "Data", &DATA, "O"),
];
static GUIDE_RESPONSE_FIELDS: [Field; 2] = [
    f(0, "Paging", &PAGING, "M"),
    f(1, "ProgramList", &PROGRAMS, "M"),
];
static RECORD_FIELDS: [Field; 4] = [
    f(0, "ProgramIdentifier", &S255, "M"),
    f(1, "ShouldRecordSeries", &t::BOOL, "M"),
    f(2, "ExternalIDList", &ADDITIONAL_INFOS_255, "O"),
    f(3, "Data", &DATA, "O"),
];

static COMMANDS: [CommandDef; 8] = [
    CommandDef::request(
        cmd::CHANGE_CHANNEL,
        "ChangeChannel",
        Response::Command(cmd::CHANGE_CHANNEL_RESPONSE),
        &CHANGE_FIELDS,
        "CL | LI",
    ),
    CommandDef::response(
        cmd::CHANGE_CHANNEL_RESPONSE,
        "ChangeChannelResponse",
        &CHANGE_RESPONSE_FIELDS,
        "CL | LI",
    ),
    CommandDef::request(
        cmd::CHANGE_CHANNEL_BY_NUMBER,
        "ChangeChannelByNumber",
        Response::Status,
        &NUMBER_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::SKIP_CHANNEL,
        "SkipChannel",
        Response::Status,
        &SKIP_FIELDS,
        "M",
    ),
    CommandDef::request(
        cmd::GET_PROGRAM_GUIDE,
        "GetProgramGuide",
        Response::Command(cmd::PROGRAM_GUIDE_RESPONSE),
        &GUIDE_FIELDS,
        "EG",
    ),
    CommandDef::response(
        cmd::PROGRAM_GUIDE_RESPONSE,
        "ProgramGuideResponse",
        &GUIDE_RESPONSE_FIELDS,
        "EG",
    ),
    CommandDef::request(
        cmd::RECORD_PROGRAM,
        "RecordProgram",
        Response::Status,
        &RECORD_FIELDS,
        "RP & EG",
    ),
    CommandDef::request(
        cmd::CANCEL_RECORD_PROGRAM,
        "CancelRecordProgram",
        Response::Status,
        &RECORD_FIELDS,
        "RP & EG",
    ),
];

/// The cluster definition (App 6.6).
pub static DEF: ClusterDef = ClusterDef {
    id: ID,
    name: "Channel",
    revision: REVISION,
    classification: Classification::Application,
    quality: 0,
    features: &FEATURES,
    attributes: &ATTRIBUTES,
    commands: &COMMANDS,
    events: &[],
};

/// A Channel cluster's configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// ChannelList: the channels, in order; `None` without the feature.
    pub channels: Option<Vec<ChannelInfo>>,
    /// LineupInfo: the lineup at start, or `None` for null; `None`
    /// without the feature.
    pub lineup: Option<Option<LineupInfo>>,
    /// CurrentChannel, if served: the channel at start, or `None` when
    /// none is tuned to.
    pub current: Option<Option<ChannelInfo>>,
    /// ElectronicGuide.
    pub guide: bool,
    /// RecordProgram.
    pub record: bool,
}

#[derive(Clone)]
pub(crate) struct Channel {
    config: Config,
    channels: Vec<ChannelInfo>,
    lineup: Option<LineupInfo>,
    current: Option<ChannelInfo>,
    follows: bool,
    /// The last command was answered by the node itself.
    answered: bool,
}

/// The levels ChangeChannel matches at, most significant first.
fn levels(c: &ChannelInfo) -> [Option<String>; 5] {
    let mut number = vec![format!("{}.{}", c.major, c.minor)];
    if c.minor == 0 {
        number.push(c.major.to_string());
    }
    [
        c.identifier.clone(),
        c.affiliate_call_sign.clone(),
        c.call_sign.clone(),
        c.name.clone(),
        Some(number.join("\u{1F}")),
    ]
}

impl Channel {
    fn has_list(&self) -> bool {
        self.config.channels.is_some()
    }

    /// The channels the match string names, at the first level any does.
    fn matches(&self, m: &str) -> Vec<usize> {
        let m = m.to_lowercase();
        for level in 0..5 {
            let found: Vec<usize> = self
                .channels
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    levels(c)[level].as_ref().is_some_and(|s| {
                        if level == 4 {
                            s.split('\u{1F}').any(|n| n == m)
                        } else {
                            !s.is_empty() && s.to_lowercase() == m
                        }
                    })
                })
                .map(|(i, _)| i)
                .collect();
            if !found.is_empty() {
                return found;
            }
        }
        Vec::new()
    }

    /// Tune to the channel at `i` of the list. The node keeps the
    /// channel tuned to even when CurrentChannel is not served, so that
    /// SkipChannel steps from it.
    fn tune(&mut self, i: usize, out: &mut Out) {
        let c = self.channels[i].clone();
        if !self.follows && self.current.as_ref() != Some(&c) {
            self.current = Some(c.clone());
            if self.config.current.is_some() {
                out.changed.push((ID, attr::CURRENT_CHANNEL));
            }
        }
        out.effects.push(Effect::Channel(Action::Tune(c)));
    }

    fn decode_list(v: &Value) -> Option<Vec<ChannelInfo>> {
        let Value::Array(items) = v else {
            return None;
        };
        items
            .iter()
            .map(|e| ChannelInfo::decode(&e.value))
            .collect()
    }
}

fn encode_list(list: &[ChannelInfo]) -> Value {
    Value::Array(
        list.iter()
            .map(|c| Element::anonymous(c.encode()))
            .collect(),
    )
}

impl Part for Channel {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        let mut i = InstanceConfig::default();
        let c = &self.config;
        for (bit, on) in [
            (feature::CHANNEL_LIST, c.channels.is_some()),
            (feature::LINEUP_INFO, c.lineup.is_some()),
            (feature::ELECTRONIC_GUIDE, c.guide),
            (feature::RECORD_PROGRAM, c.record),
        ] {
            if on {
                i.feature_map |= bit;
            }
        }
        if c.current.is_some() {
            i.attributes.insert(attr::CURRENT_CHANNEL);
        }
        i
    }

    /// A lineup's type is MSO.
    fn check(&self) -> Result<(), ()> {
        let ok = self
            .config
            .lineup
            .as_ref()
            .is_none_or(|l| l.as_ref().is_none_or(|l| l.lineup_info_type == 0));
        ok.then_some(()).ok_or(())
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        match attribute {
            attr::CHANNEL_LIST if self.has_list() => Ok(encode_list(&self.channels)),
            attr::LINEUP if self.config.lineup.is_some() => {
                Ok(self.lineup.as_ref().map_or(Value::Null, |l| l.encode()))
            }
            attr::CURRENT_CHANNEL if self.config.current.is_some() => {
                Ok(self.current.as_ref().map_or(Value::Null, |c| c.encode()))
            }
            _ => Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
    }

    /// Asked after the command ran: whether the application is to answer
    /// it.
    fn defers_command(&self, _command: u32) -> bool {
        !self.answered
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, out: &mut Out) -> Invoked {
        self.answered = true;
        let list = self.has_list();
        let response = |s| {
            Invoked::Response(
                cmd::CHANGE_CHANNEL_RESPONSE,
                change_channel_response(s, None),
            )
        };
        match command {
            cmd::CHANGE_CHANNEL if list => {
                let m = crate::fields::string(fields, 0).unwrap_or("");
                match self.matches(m)[..] {
                    [] => response(ChangeStatus::NoMatches),
                    [i] => {
                        self.tune(i, out);
                        response(ChangeStatus::Success)
                    }
                    _ => response(ChangeStatus::MultipleMatches),
                }
            }
            cmd::CHANGE_CHANNEL_BY_NUMBER if list => {
                let n = |tag| crate::fields::uint(fields, tag).and_then(|n| u16::try_from(n).ok());
                let (Some(major), Some(minor)) = (n(0), n(1)) else {
                    return status(Status::INVALID_COMMAND);
                };
                match self
                    .channels
                    .iter()
                    .position(|c| c.major == major && c.minor == minor)
                {
                    Some(i) => {
                        self.tune(i, out);
                        status(Status::SUCCESS)
                    }
                    None => status(Status::NOT_FOUND),
                }
            }
            cmd::SKIP_CHANNEL if list => {
                let count = match crate::fields::get(fields, 0) {
                    Some(Value::Signed(n)) => *n,
                    Some(Value::Unsigned(n)) => i64::try_from(*n).unwrap_or(0),
                    _ => return status(Status::INVALID_COMMAND),
                };
                let len = self.channels.len() as i64;
                if len == 0 {
                    return status(Status::INVALID_IN_STATE);
                }
                // From no channel, the first step lands on the first
                // channel forward or the last backward.
                let from = self
                    .current
                    .as_ref()
                    .and_then(|c| self.channels.iter().position(|x| x == c))
                    .map_or(if count >= 0 { -1 } else { len }, |i| i as i64);
                let to = (from + count).rem_euclid(len) as usize;
                self.tune(to, out);
                status(Status::SUCCESS)
            }
            cmd::CHANGE_CHANNEL => {
                self.answered = false;
                response(ChangeStatus::Success)
            }
            cmd::CHANGE_CHANNEL_BY_NUMBER | cmd::SKIP_CHANNEL => {
                self.answered = false;
                status(Status::SUCCESS)
            }
            cmd::GET_PROGRAM_GUIDE => {
                let start = crate::fields::uint(fields, 0).unwrap_or(0);
                let end = crate::fields::uint(fields, 1).unwrap_or(0);
                if start >= end {
                    return status(Status::INVALID_ACTION);
                }
                self.answered = false;
                Invoked::Response(
                    cmd::PROGRAM_GUIDE_RESPONSE,
                    program_guide_response(None, None, &[], 0).unwrap_or(Value::Null),
                )
            }
            cmd::RECORD_PROGRAM | cmd::CANCEL_RECORD_PROGRAM => {
                self.answered = false;
                status(Status::SUCCESS)
            }
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    /// The channel list and lineup as they change; the channel tuned to,
    /// or null for none.
    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        match attribute {
            attr::CHANNEL_LIST if self.has_list() => {
                let list = Self::decode_list(value).ok_or(Status::CONSTRAINT_ERROR)?;
                if list != self.channels {
                    self.channels = list;
                    out.changed.push((ID, attribute));
                }
            }
            attr::LINEUP if self.config.lineup.is_some() => {
                let l = match value {
                    Value::Null => None,
                    v => Some(LineupInfo::decode(v).ok_or(Status::CONSTRAINT_ERROR)?),
                };
                if l != self.lineup {
                    self.lineup = l;
                    out.changed.push((ID, attribute));
                }
            }
            // Taken even when CurrentChannel is not served: SkipChannel
            // steps from the channel the thing is on.
            attr::CURRENT_CHANNEL if self.config.current.is_some() || self.has_list() => {
                let c = match value {
                    Value::Null => None,
                    v => Some(ChannelInfo::decode(v).ok_or(Status::CONSTRAINT_ERROR)?),
                };
                if c != self.current {
                    self.current = c;
                    if self.config.current.is_some() {
                        out.changed.push((ID, attribute));
                    }
                }
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        Ok(())
    }

    fn follow_reports(&mut self) {
        self.follows = true;
    }
}

impl super::Device {
    /// With a Channel cluster (App 6.6).
    pub fn with_channel(self, config: Config) -> Self {
        self.with_part(Channel {
            channels: config.channels.clone().unwrap_or_default(),
            lineup: config.lineup.clone().flatten(),
            current: config.current.clone().flatten(),
            follows: false,
            answered: true,
            config,
        })
    }
}
