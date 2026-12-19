//! The client side of Content Control (App 6.13, provisional; built only
//! with the `provisional` feature): requests built so that what the
//! cluster asks of a client holds before they are sent, and the advice to
//! move the user off a default PIN.
//!
//! UpdatePIN, ResetPIN, Enable and Disable are to be sent as Timed
//! Invokes ([`needs_timed`]).

use weft_im::engine::client::Command;
use weft_tlv::{Element, Value};

use crate::im::{command, fields};

/// Cluster ID.
pub const ID: u32 = 0x050F;

/// Command IDs (App 6.13.8).
pub mod cmd {
    #![allow(missing_docs)]
    pub const UPDATE_PIN: u32 = 0x00;
    pub const RESET_PIN: u32 = 0x01;
    pub const RESET_PIN_RESPONSE: u32 = 0x02;
    pub const ENABLE: u32 = 0x03;
    pub const DISABLE: u32 = 0x04;
    pub const ADD_BONUS_TIME: u32 = 0x05;
    pub const SET_SCREEN_DAILY_TIME: u32 = 0x06;
    pub const BLOCK_UNRATED_CONTENT: u32 = 0x07;
    pub const UNBLOCK_UNRATED_CONTENT: u32 = 0x08;
    pub const SET_ON_DEMAND_RATING_THRESHOLD: u32 = 0x09;
    pub const SET_SCHEDULED_CONTENT_RATING_THRESHOLD: u32 = 0x0A;
    pub const ADD_BLOCK_CHANNELS: u32 = 0x0B;
    pub const REMOVE_BLOCK_CHANNELS: u32 = 0x0C;
    pub const ADD_BLOCK_APPLICATIONS: u32 = 0x0D;
    pub const REMOVE_BLOCK_APPLICATIONS: u32 = 0x0E;
    pub const SET_BLOCK_CONTENT_TIME_WINDOW: u32 = 0x0F;
    pub const REMOVE_BLOCK_CONTENT_TIME_WINDOW: u32 = 0x10;
}

/// Whether a command is to go as a Timed Invoke.
pub fn needs_timed(command: u32) -> bool {
    matches!(
        command,
        cmd::UPDATE_PIN | cmd::RESET_PIN | cmd::ENABLE | cmd::DISABLE
    )
}

/// Why a request was not built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// A PIN is one to six digits.
    BadPin,
    /// A client with Operate privilege only must give the PIN.
    PinNeeded,
    /// The rating is not one of the cluster's list of ratings.
    UnknownRating,
    /// The channel is not on the Channel cluster's ChannelList.
    UnknownChannel,
    /// A channel to block carries an index: the server gives it one.
    ChannelIndexSet,
    /// A time period ends before it starts, or is out of range.
    BadPeriod,
    /// The window names a day another window of the list has already.
    DayTaken,
    /// The window names no day, or no period.
    EmptyWindow,
}

fn pin_ok(p: &str) -> bool {
    (1..=6).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())
}

fn array(v: Vec<Value>) -> Value {
    Value::Array(v.into_iter().map(Element::anonymous).collect())
}

/// UpdatePIN, from the current PIN to a new one of one to six digits.
pub fn update_pin(endpoint: u16, old: &str, new: &str) -> Result<Command, RequestError> {
    if !pin_ok(new) {
        return Err(RequestError::BadPin);
    }
    Ok(command(
        endpoint,
        ID,
        cmd::UPDATE_PIN,
        fields(vec![
            (0, Value::Utf8(old.into())),
            (1, Value::Utf8(new.into())),
        ]),
        None,
    ))
}

/// ResetPIN, answered by ResetPINResponse.
pub fn reset_pin(endpoint: u16) -> Command {
    command(
        endpoint,
        ID,
        cmd::RESET_PIN,
        fields(vec![]),
        Some(cmd::RESET_PIN_RESPONSE),
    )
}

/// The PIN a ResetPINResponse carries.
pub fn reset_pin_response(response: &Value) -> Option<String> {
    match crate::im::field(response, 0)? {
        Value::Utf8(s) if s.len() <= 6 => Some(s.clone()),
        _ => None,
    }
}

/// AddBonusTime of `seconds`: with Manage privilege (`manage`) the PIN
/// may be left out; with Operate only it is required.
pub fn add_bonus_time(
    endpoint: u16,
    pin: Option<&str>,
    seconds: u32,
    manage: bool,
) -> Result<Command, RequestError> {
    let mut f = Vec::new();
    match pin {
        Some(p) if !pin_ok(p) => return Err(RequestError::BadPin),
        Some(p) => f.push((0, Value::Utf8(p.into()))),
        None if !manage => return Err(RequestError::PinNeeded),
        None => {}
    }
    f.push((1, Value::Unsigned(seconds.into())));
    Ok(command(endpoint, ID, cmd::ADD_BONUS_TIME, fields(f), None))
}

/// The names of a rating list (OnDemandRatings, ScheduledContentRatings)
/// as read.
pub fn rating_names(list: &Value) -> Vec<String> {
    crate::im::entries(list)
        .iter()
        .filter_map(|e| match crate::im::field(&e.value, 0) {
            Some(Value::Utf8(s)) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

/// SetOnDemandRatingThreshold (or, `scheduled`, the scheduled content's)
/// to one of the ratings the server lists in the matching attribute.
pub fn set_threshold(
    endpoint: u16,
    rating: &str,
    ratings: &Value,
    scheduled: bool,
) -> Result<Command, RequestError> {
    if !rating_names(ratings).iter().any(|r| r == rating) {
        return Err(RequestError::UnknownRating);
    }
    let id = if scheduled {
        cmd::SET_SCHEDULED_CONTENT_RATING_THRESHOLD
    } else {
        cmd::SET_ON_DEMAND_RATING_THRESHOLD
    };
    Ok(command(
        endpoint,
        ID,
        id,
        fields(vec![(0, Value::Utf8(rating.into()))]),
        None,
    ))
}

/// A channel to block, as the Channel cluster's ChannelList gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    /// MajorNumber.
    pub major: u16,
    /// MinorNumber.
    pub minor: u16,
    /// Identifier, when the channel has one.
    pub identifier: Option<String>,
}

impl Channel {
    /// A ChannelInfoStruct of a ChannelList.
    pub fn from_channel_info(v: &Value) -> Option<Self> {
        let n = |t| match crate::im::field(v, t) {
            Some(Value::Unsigned(n)) => u16::try_from(*n).ok(),
            _ => None,
        };
        Some(Self {
            major: n(0)?,
            minor: n(1)?,
            identifier: match crate::im::field(v, 5) {
                Some(Value::Utf8(s)) => Some(s.clone()),
                _ => None,
            },
        })
    }
}

/// AddBlockChannels for channels of the Channel cluster's `channel_list`,
/// each sent with a null BlockChannelIndex for the server to fill.
pub fn add_block_channels(
    endpoint: u16,
    channels: &[Channel],
    channel_list: &Value,
) -> Result<Command, RequestError> {
    let known: Vec<Channel> = crate::im::entries(channel_list)
        .iter()
        .filter_map(|e| Channel::from_channel_info(&e.value))
        .collect();
    if !channels.iter().all(|c| known.contains(c)) {
        return Err(RequestError::UnknownChannel);
    }
    let list = channels
        .iter()
        .map(|c| {
            let mut s = vec![
                (0, Value::Null),
                (1, Value::Unsigned(c.major.into())),
                (2, Value::Unsigned(c.minor.into())),
            ];
            if let Some(i) = &c.identifier {
                s.push((3, Value::Utf8(i.clone())));
            }
            fields(s)
        })
        .collect();
    Ok(command(
        endpoint,
        ID,
        cmd::ADD_BLOCK_CHANNELS,
        fields(vec![(0, array(list))]),
        None,
    ))
}

/// A period of a day: (hour, minute) to (hour, minute).
pub type Period = ((u8, u8), (u8, u8));

fn period_ok(((sh, sm), (eh, em)): Period) -> bool {
    sh <= 23 && eh <= 23 && sm <= 59 && em <= 59 && (eh > sh || (eh == sh && em > sm))
}

/// SetBlockContentTimeWindow: a new window (`index` None) or a change of
/// window `index`, on the days of `days` (bit 0 Sunday). Each period ends
/// after it starts, and no day may be in another window of the current
/// BlockContentTimeWindow (`current`).
pub fn set_block_content_time_window(
    endpoint: u16,
    index: Option<u16>,
    days: u8,
    periods: &[Period],
    current: &Value,
) -> Result<Command, RequestError> {
    if days & 0x7F == 0 || days & 0x80 != 0 || periods.is_empty() {
        return Err(RequestError::EmptyWindow);
    }
    if !periods.iter().all(|p| period_ok(*p)) {
        return Err(RequestError::BadPeriod);
    }
    let taken = crate::im::entries(current)
        .iter()
        .filter(|e| match (index, crate::im::field(&e.value, 0)) {
            (Some(i), Some(Value::Unsigned(n))) => *n != u64::from(i),
            _ => true,
        })
        .filter_map(|e| match crate::im::field(&e.value, 1) {
            Some(Value::Unsigned(d)) => u8::try_from(*d).ok(),
            _ => None,
        })
        .fold(0u8, |a, d| a | d);
    if taken & days != 0 {
        return Err(RequestError::DayTaken);
    }
    let periods = periods
        .iter()
        .map(|((sh, sm), (eh, em))| {
            fields(vec![
                (0, Value::Unsigned((*sh).into())),
                (1, Value::Unsigned((*sm).into())),
                (2, Value::Unsigned((*eh).into())),
                (3, Value::Unsigned((*em).into())),
            ])
        })
        .collect();
    let window = fields(vec![
        (0, index.map_or(Value::Null, |i| Value::Unsigned(i.into()))),
        (1, Value::Unsigned(days.into())),
        (2, array(periods)),
    ]);
    Ok(command(
        endpoint,
        ID,
        cmd::SET_BLOCK_CONTENT_TIME_WINDOW,
        fields(vec![(0, window)]),
        None,
    ))
}

/// What a client knows of a device's PIN, to encourage the user to move
/// off a default one before configuring Content Control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinAdvice {
    default_in_use: bool,
}

impl PinAdvice {
    /// The PIN in use is the device's default: given out of band, or the
    /// one a ResetPIN answered with.
    pub fn default_pin(&mut self) {
        self.default_in_use = true;
    }

    /// The user set a PIN of their own with UpdatePIN.
    pub fn updated(&mut self) {
        self.default_in_use = false;
    }

    /// Whether to ask the user to choose a PIN of their own before
    /// changing settings.
    pub fn suggest_update(&self) -> bool {
        self.default_in_use
    }
}
