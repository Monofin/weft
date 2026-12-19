//! What a client infers from a node's endpoints for its user: which
//! physical device a plug-in or mounted load control is (Device Library
//! 5.1 and 5.2), and how the endpoints of a multi-switch device are
//! labelled and ordered (6.6.4.2).

use weft_im::model::common::SemanticTag;
use weft_tlv::Value;

use crate::fields::{field, items, uint};

/// On/Off Plug-in Unit.
pub const ON_OFF_PLUG_IN: u32 = 0x010A;
/// Mounted On/Off Control.
pub const MOUNTED_ON_OFF: u32 = 0x010F;
/// Dimmable Plug-In Unit.
pub const DIMMABLE_PLUG_IN: u32 = 0x010B;
/// Mounted Dimmable Load Control.
pub const MOUNTED_DIMMABLE: u32 = 0x0110;

/// The Common Number semantic tag namespace.
pub const COMMON_NUMBER: u8 = 0x07;

/// The physical device an endpoint stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Physical {
    /// A plug-in unit.
    PlugIn,
    /// A mounted (wired-in) control.
    Mounted,
    /// Either: a device from before the two were told apart.
    Either,
}

/// Which family a guess is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Load {
    /// On/Off.
    OnOff,
    /// Dimmable.
    Dimmable,
}

/// A device type list from a Descriptor's DeviceTypeList: (type, revision).
pub fn device_types(v: &Value) -> Vec<(u32, u16)> {
    items(v)
        .into_iter()
        .filter_map(|d| {
            let t = u32::try_from(uint(d, 0)?).ok()?;
            let r = u16::try_from(uint(d, 1)?).ok()?;
            Some((t, r))
        })
        .collect()
}

/// The physical device behind an endpoint, from the revisions of the
/// plug-in and mounted device types it lists. Any listing of the mounted
/// type means mounted. The plug-in type alone is a plug-in from the
/// revision that came with the mounted type onward, and could be either
/// below it. `None` when the endpoint lists neither type of the family.
pub fn physical(device_types: &[(u32, u16)], load: Load) -> Option<Physical> {
    let (plug_in, mounted, first_split) = match load {
        Load::OnOff => (ON_OFF_PLUG_IN, MOUNTED_ON_OFF, 4),
        Load::Dimmable => (DIMMABLE_PLUG_IN, MOUNTED_DIMMABLE, 5),
    };
    let rev = |t| device_types.iter().find(|(d, _)| *d == t).map(|(_, r)| *r);
    match (rev(plug_in), rev(mounted)) {
        (_, Some(_)) => Some(Physical::Mounted),
        (Some(r), None) if r >= first_split => Some(Physical::PlugIn),
        (Some(_), None) => Some(Physical::Either),
        (None, None) => None,
    }
}

/// Both families at once: the first that the endpoint lists.
pub fn physical_any(device_types: &[(u32, u16)]) -> Option<(Load, Physical)> {
    [Load::OnOff, Load::Dimmable]
        .into_iter()
        .find_map(|l| physical(device_types, l).map(|p| (l, p)))
}

/// A TagList from a Descriptor.
pub fn tags(v: &Value) -> Vec<SemanticTag> {
    items(v)
        .into_iter()
        .filter_map(|t| {
            let mfg_code = match field(t, 0)? {
                Value::Null => None,
                v => Some(u16::try_from(crate::fields::as_uint(v)?).ok()?),
            };
            let label = match field(t, 3) {
                None => None,
                Some(Value::Null) => Some(None),
                Some(Value::Utf8(s)) => Some(Some(s.clone())),
                Some(_) => return None,
            };
            Some(SemanticTag {
                mfg_code,
                namespace: u8::try_from(uint(t, 1)?).ok()?,
                tag: u8::try_from(uint(t, 2)?).ok()?,
                label,
            })
        })
        .collect()
}

/// The Common Number of an endpoint's tags, when it has one.
pub fn number(tags: &[SemanticTag]) -> Option<u8> {
    tags.iter()
        .find(|t| t.mfg_code.is_none() && t.namespace == COMMON_NUMBER)
        .map(|t| t.tag)
}

/// What to show the user for one tag: its label when it has one, the
/// number for a Common Number tag, and otherwise the namespace and tag
/// as numbers for the client's own tables to name.
pub fn tag_text(t: &SemanticTag) -> String {
    match (&t.label, t.mfg_code, t.namespace) {
        (Some(Some(l)), _, _) => l.clone(),
        (_, None, COMMON_NUMBER) => t.tag.to_string(),
        (_, Some(m), ns) => format!("{m:04X}:{ns:02X}:{:02X}", t.tag),
        (_, None, ns) => format!("{ns:02X}:{:02X}", t.tag),
    }
}

/// One endpoint of a multi-switch device as the user sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchEntry {
    /// The endpoint.
    pub endpoint: u16,
    /// The text of each of its tags.
    pub texts: Vec<String>,
    /// Its Common Number, if tagged with one.
    pub number: Option<u8>,
}

/// The endpoints of a multi-switch device in the order to present them:
/// by Common Number where tagged, endpoints without one after those in
/// their given order.
pub fn switch_order(endpoints: &[(u16, Vec<SemanticTag>)]) -> Vec<SwitchEntry> {
    let mut v: Vec<SwitchEntry> = endpoints
        .iter()
        .map(|(e, t)| SwitchEntry {
            endpoint: *e,
            texts: t.iter().map(tag_text).collect(),
            number: number(t),
        })
        .collect();
    v.sort_by_key(|s| (s.number.is_none(), s.number));
    v
}
