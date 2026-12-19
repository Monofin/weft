//! The node's persistent state as one TLV record: the fabric table with
//! its keys, the non-volatile attributes of the root node clusters, and
//! what an interrupted fail-safe left uncommitted (CORE-11.10.7.2-010).
//!
//! Breadcrumb is not kept: it starts at zero on every start (11.10.6.1).

use weft_crypto::KeyPair;
use weft_tlv::{Element, Tag, Value};
use zeroize::Zeroizing;

use crate::core::{NodeCore, Terms, Uncommitted};
use crate::fabric::Fabric;

/// The record format.
const VERSION: u64 = 1;

/// Why a stored record was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Corrupt(pub &'static str);

pub(crate) fn c(n: u8, v: Value) -> Element {
    Element::new(Tag::Context(n), v)
}

fn fabric_value(f: &Fabric) -> Value {
    let key = f.key.private_bytes();
    let mut m = vec![
        c(1, Value::Unsigned(f.index.into())),
        c(2, Value::Bytes(f.rcac.clone())),
        c(4, Value::Bytes(f.noc.clone())),
        c(6, Value::Bytes(key.to_vec())),
        c(
            14,
            Value::Array(
                f.ipks
                    .iter()
                    .map(|(t, k)| {
                        Element::anonymous(Value::Structure(vec![
                            c(0, Value::Unsigned(*t)),
                            c(1, Value::Bytes(k.to_vec())),
                        ]))
                    })
                    .collect(),
            ),
        ),
        c(8, Value::Unsigned(f.vendor_id.into())),
        c(9, Value::Utf8(f.label.clone())),
        c(11, Value::Unsigned(f.fabric_id)),
        c(12, Value::Unsigned(f.node_id)),
        c(13, Value::Bytes(f.root_public_key.to_vec())),
    ];
    if let Some(i) = &f.icac {
        m.push(c(3, Value::Bytes(i.clone())));
    }
    if let Some(v) = &f.vvsc {
        m.push(c(5, Value::Bytes(v.clone())));
    }
    if let Some(s) = &f.vid_statement {
        m.push(c(10, Value::Bytes(s.to_vec())));
    }
    Value::Structure(m)
}

pub(crate) struct Fields<'a>(&'a [Element]);

impl<'a> Fields<'a> {
    pub(crate) fn of(v: &'a Value) -> Result<Self, Corrupt> {
        match v {
            Value::Structure(m) => Ok(Self(m)),
            _ => Err(Corrupt("not a structure")),
        }
    }
    pub(crate) fn get(&self, n: u8) -> Option<&'a Value> {
        self.0
            .iter()
            .find(|e| e.tag == Tag::Context(n))
            .map(|e| &e.value)
    }
    pub(crate) fn uint(&self, n: u8) -> Result<u64, Corrupt> {
        match self.get(n) {
            Some(Value::Unsigned(v)) => Ok(*v),
            _ => Err(Corrupt("missing integer")),
        }
    }
    pub(crate) fn small<T: TryFrom<u64>>(&self, n: u8) -> Result<T, Corrupt> {
        T::try_from(self.uint(n)?).map_err(|_| Corrupt("integer out of range"))
    }
    pub(crate) fn bytes(&self, n: u8) -> Result<&'a [u8], Corrupt> {
        self.opt_bytes(n)?.ok_or(Corrupt("missing octet string"))
    }
    pub(crate) fn opt_bytes(&self, n: u8) -> Result<Option<&'a [u8]>, Corrupt> {
        match self.get(n) {
            Some(Value::Bytes(b)) => Ok(Some(b)),
            None => Ok(None),
            _ => Err(Corrupt("not an octet string")),
        }
    }
    pub(crate) fn string(&self, n: u8) -> Result<String, Corrupt> {
        match self.get(n) {
            Some(Value::Utf8(s)) => Ok(s.clone()),
            _ => Err(Corrupt("missing string")),
        }
    }
    pub(crate) fn boolean(&self, n: u8) -> Result<bool, Corrupt> {
        match self.get(n) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(Corrupt("missing boolean")),
        }
    }
    pub(crate) fn array(&self, n: u8) -> Result<&'a [Element], Corrupt> {
        match self.get(n) {
            Some(Value::Array(a)) => Ok(a),
            _ => Err(Corrupt("missing array")),
        }
    }
}

pub(crate) fn fixed<const N: usize>(b: &[u8], what: &'static str) -> Result<[u8; N], Corrupt> {
    b.try_into().map_err(|_| Corrupt(what))
}

fn fabric_from(v: &Value) -> Result<Fabric, Corrupt> {
    let m = Fields::of(v)?;
    Ok(Fabric {
        index: m.small(1)?,
        rcac: m.bytes(2)?.to_vec(),
        icac: m.opt_bytes(3)?.map(<[u8]>::to_vec),
        noc: m.bytes(4)?.to_vec(),
        vvsc: m.opt_bytes(5)?.map(<[u8]>::to_vec),
        key: KeyPair::from_private_bytes(m.bytes(6)?).map_err(|_| Corrupt("operational key"))?,
        ipks: m
            .array(14)?
            .iter()
            .map(|e| {
                let k = Fields::of(&e.value)?;
                Ok((k.uint(0)?, fixed(k.bytes(1)?, "IPK length")?))
            })
            .collect::<Result<_, Corrupt>>()?,
        vendor_id: m.small(8)?,
        label: m.string(9)?,
        vid_statement: m
            .opt_bytes(10)?
            .map(|b| fixed(b, "statement length"))
            .transpose()?,
        fabric_id: m.uint(11)?,
        node_id: m.uint(12)?,
        root_public_key: fixed(m.bytes(13)?, "root key length")?,
    })
}

impl NodeCore {
    /// The persistent state as a TLV record. It holds private keys: store
    /// it where only the node can read it.
    pub fn snapshot(&self) -> Zeroizing<Vec<u8>> {
        let fabrics = self
            .fabrics
            .iter()
            .map(|f| Element::anonymous(fabric_value(f)))
            .collect();
        let mut m = vec![
            c(0, Value::Unsigned(VERSION)),
            c(1, Value::Array(fabrics)),
            c(2, Value::Unsigned(self.fabrics.last_index().into())),
            c(3, Value::Unsigned(self.regulatory_config.into())),
            c(4, Value::Utf8(self.location.clone())),
            c(5, Value::Utf8(self.node_label.clone())),
            c(6, Value::Bool(self.local_config_disabled)),
            c(8, Value::Unsigned(self.last_known_good.into())),
            c(9, Value::Utf8(self.unique_id.clone())),
        ];
        m.push(c(11, self.groups.to_value()));
        if let Some(v) = self.group_control_counter {
            m.push(c(50, Value::Unsigned(v.into())));
        }
        if let Some(v) = self.group_data_counter {
            m.push(c(52, Value::Unsigned(v.into())));
        }
        #[cfg(feature = "provisional")]
        if let Some(r) = &self.network_recovery {
            m.push(c(51, Value::Bytes(r.identifier.to_vec())));
        }
        let d = &self.diagnostics;
        m.push(c(
            12,
            Value::Structure(vec![
                c(0, Value::Unsigned(d.reboot_count.into())),
                c(1, Value::Unsigned(d.operational_seconds(self.now()))),
            ]),
        ));
        if let Some(ts) = &self.time_sync {
            m.push(c(20, ts.to_value()));
        }
        if let Some(r) = &self.ota_requestor {
            m.push(c(21, r.to_value()));
        }
        if let Some(icd) = &self.icd {
            m.push(c(22, icd.to_value()));
        }
        if let Some(tls) = &self.tls {
            m.push(c(30, tls.to_value()));
        }
        if let Some(ds) = &self.jf_datastore {
            m.push(c(41, ds.to_value()));
        }
        if let Some(j) = &self.joint_fabric {
            m.push(c(40, j.to_value()));
        }
        let l = &self.localization;
        m.push(c(
            13,
            Value::Structure(vec![
                c(0, Value::Utf8(l.active_locale.clone())),
                c(1, Value::Unsigned(l.hour_format.into())),
                c(2, Value::Unsigned(l.calendar.into())),
                c(3, Value::Unsigned(l.temperature_unit.into())),
            ]),
        ));
        if let Some(t) = &self.terms {
            let mut tm = vec![
                c(0, Value::Unsigned(t.accepted_version.into())),
                c(1, Value::Unsigned(t.acknowledgements.into())),
                c(2, Value::Bool(t.acknowledgements_required)),
            ];
            if let Some(d) = t.update_deadline {
                tm.push(c(3, Value::Unsigned(d.into())));
            }
            m.push(c(7, Value::Structure(tm)));
        }
        let u = self.uncommitted();
        let mut um = Vec::new();
        if let Some(a) = u.added {
            um.push(c(0, Value::Unsigned(a.into())));
        }
        if let Some(p) = &u.updated {
            um.push(c(1, fabric_value(p)));
        }
        if !um.is_empty() {
            m.push(c(10, Value::Structure(um)));
        }
        Zeroizing::new(
            Element::anonymous(Value::Structure(m))
                .encode()
                .expect("encodable"),
        )
    }

    /// Restores a record from [`Self::snapshot`] into a node in its
    /// factory state, then undoes what an interrupted fail-safe left
    /// (CORE-11.10.7.2-010). The Terms and Conditions requirements stay
    /// those of the running firmware (11.10.6.7).
    pub fn restore(&mut self, record: &[u8]) -> Result<(), Corrupt> {
        let root = Element::decode(record).map_err(|_| Corrupt("not TLV"))?;
        let m = Fields::of(&root.value)?;
        if m.uint(0)? != VERSION {
            return Err(Corrupt("unknown record version"));
        }
        let mut fabrics = crate::fabric::FabricTable::default();
        for e in m.array(1)? {
            let f = fabric_from(&e.value)?;
            if f.index == 0 || f.index == 255 || fabrics.get(f.index).is_some() {
                return Err(Corrupt("fabric index"));
            }
            fabrics.insert(f);
        }
        fabrics.set_last_index(m.small(2)?);
        let regulatory: u8 = m.small(3)?;
        if regulatory > 2 {
            return Err(Corrupt("regulatory config"));
        }
        let terms = match (m.get(7), &self.terms) {
            (Some(v), Some(current)) => {
                let t = Fields::of(v)?;
                let mut terms = Terms {
                    accepted_version: t.small(0)?,
                    acknowledgements: t.small(1)?,
                    acknowledgements_required: t.boolean(2)?,
                    update_deadline: match t.get(3) {
                        Some(Value::Unsigned(d)) => {
                            Some(u32::try_from(*d).map_err(|_| Corrupt("deadline"))?)
                        }
                        _ => None,
                    },
                    ..current.clone()
                };
                terms.update(current.min_required_version, current.required);
                Some(terms)
            }
            (_, current) => current.clone(),
        };
        let uncommitted = match m.get(10) {
            Some(v) => {
                let u = Fields::of(v)?;
                Uncommitted {
                    added: match u.get(0) {
                        Some(_) => Some(u.small(0)?),
                        None => None,
                    },
                    updated: u.get(1).map(fabric_from).transpose()?,
                }
            }
            None => Uncommitted::default(),
        };
        let location = m.string(4)?;
        let node_label = m.string(5)?;
        let local_config_disabled = m.boolean(6)?;
        let last_known_good: u32 = m.small(8)?;
        let unique_id = m.string(9)?;
        if let Some(g) = m.get(11) {
            self.groups.restore(g)?;
        }
        if m.get(50).is_some() {
            self.group_control_counter = Some(m.small(50)?);
        }
        if m.get(52).is_some() {
            self.group_data_counter = Some(m.small(52)?);
        }
        // The RecoveryIdentifier stays as it was until a factory reset.
        #[cfg(feature = "provisional")]
        if let (Some(r), Some(Value::Bytes(b))) = (&mut self.network_recovery, m.get(51))
            && let Ok(id) = <[u8; 8]>::try_from(b.as_slice())
        {
            r.identifier = id;
        }
        if let Some(v) = m.get(12) {
            let d = Fields::of(v)?;
            self.diagnostics.reboot_count = d.small(0)?;
            self.diagnostics.operational_before = d.uint(1)?;
            self.diagnostics.saved_hours = self.diagnostics.operational_before / 3600;
        }
        if let (Some(v), Some(ts)) = (m.get(20), self.time_sync.as_mut()) {
            ts.restore(v);
        }
        if let (Some(v), Some(r)) = (m.get(21), self.ota_requestor.as_mut()) {
            r.restore(v);
        }
        if let (Some(v), Some(icd)) = (m.get(22), self.icd.as_mut()) {
            icd.restore(v)?;
        }
        if let (Some(v), Some(tls)) = (m.get(30), self.tls.as_mut()) {
            tls.restore(v)?;
        }
        if let (Some(v), Some(ds)) = (m.get(41), self.jf_datastore.as_mut()) {
            ds.restore(v)?;
        }
        if let (Some(v), Some(j)) = (m.get(40), self.joint_fabric.as_mut()) {
            j.restore(v)?;
        }
        if let Some(v) = m.get(13) {
            // A value the firmware no longer supports gives way to its
            // default.
            let l = Fields::of(v)?;
            let cfg = &self.localization_config;
            let mut loc = crate::diagnostics::Localization::defaults(cfg);
            let locale = l.string(0)?;
            if cfg
                .locales
                .as_ref()
                .is_some_and(|(s, _)| s.contains(&locale))
            {
                loc.active_locale = locale;
            }
            let hour: u8 = l.small(1)?;
            if matches!(hour, 0 | 1 | 255) {
                loc.hour_format = hour;
            }
            let cal: u8 = l.small(2)?;
            if cfg
                .time_format
                .as_ref()
                .and_then(|t| t.calendars.as_ref())
                .is_some_and(|(c, _)| c.contains(&cal))
            {
                loc.calendar = cal;
            }
            let unit: u8 = l.small(3)?;
            if cfg
                .units
                .as_ref()
                .and_then(|u| u.as_ref())
                .is_some_and(|(u, _)| u.contains(&unit))
            {
                loc.temperature_unit = unit;
            }
            self.localization = loc;
        }
        self.fabrics = fabrics;
        self.regulatory_config = regulatory;
        self.location = location;
        self.node_label = node_label;
        self.local_config_disabled = local_config_disabled;
        self.last_known_good = self.last_known_good.max(last_known_good);
        self.unique_id = unique_id;
        self.terms = terms;
        self.recover(uncommitted);
        Ok(())
    }
}
