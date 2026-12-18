//! Quieter reporting for readings the application reports (the Q quality
//! as the electrical measurement clusters define it, App 2.12.6.2,
//! 2.13.6.4): an attribute is marked ready for report at most once a
//! second, and a change held back is marked when that second is up.

use std::collections::BTreeMap;

use weft_tlv::Value;

/// The shortest time between two marks, in ms.
pub(crate) const SPACING: u64 = 1000;

/// When each attribute was last marked, and the ones held back.
#[derive(Clone, Default)]
pub(crate) struct Quiet {
    last: BTreeMap<u32, u64>,
    held: BTreeMap<u32, u64>,
}

impl Quiet {
    /// A change of `attribute` at `now`: whether to mark it now. If not,
    /// it is held until a second after the last mark.
    pub(crate) fn change(&mut self, attribute: u32, now: u64) -> bool {
        match self.last.get(&attribute) {
            Some(&l) if now < l + SPACING => {
                self.held.insert(attribute, l + SPACING);
                false
            }
            _ => {
                self.last.insert(attribute, now);
                self.held.remove(&attribute);
                true
            }
        }
    }

    /// The held attributes whose second is up at `now`, now marked.
    pub(crate) fn due(&mut self, now: u64) -> Vec<u32> {
        let due: Vec<u32> = self
            .held
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(a, _)| *a)
            .collect();
        for a in &due {
            self.held.remove(a);
            self.last.insert(*a, now);
        }
        due
    }

    /// When the next held attribute is due.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.held.values().min().copied()
    }
}

/// A signed value: Signed, or Unsigned up to i64::MAX.
pub(crate) fn int(v: &Value) -> Option<i64> {
    match *v {
        Value::Signed(n) => Some(n),
        Value::Unsigned(n) => i64::try_from(n).ok(),
        _ => None,
    }
}

/// A nullable signed value: `Some(None)` for null.
pub(crate) fn nullable_int(v: &Value) -> Option<Option<i64>> {
    match v {
        Value::Null => Some(None),
        v => int(v).map(Some),
    }
}

/// A structure's members as (context tag, value), refusing any other tag
/// or a repeated one.
pub(crate) fn members(v: &Value) -> Option<BTreeMap<u8, &Value>> {
    let Value::Structure(m) = v else {
        return None;
    };
    let mut out = BTreeMap::new();
    for e in m {
        let weft_tlv::Tag::Context(n) = e.tag else {
            return None;
        };
        if out.insert(n, &e.value).is_some() {
            return None;
        }
    }
    Some(out)
}
