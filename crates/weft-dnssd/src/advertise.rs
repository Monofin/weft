//! When and what a Node advertises: the Commissionable Node service across
//! Commissioning Mode, the announcement duration (5.4.2.3), Extended
//! Announcement (5.4.2.3.3) and Extended Discovery (4.3.1.2); and the
//! Operational and Commissioner services.
//!
//! [`CommissionableAdvertiser`] decides; the caller publishes what it
//! decides through a [`Responder`](crate::Responder), withdrawing the old
//! instance when the instance name changes.

use std::time::{Duration, Instant};

use weft_crypto::Drbg;

use crate::matter::{
    COMMISSIONABLE_SERVICE, COMMISSIONER_SERVICE, CommissionableTxt, CommissionerTxt,
    CommissioningMode, CommonTxt, MatterTxtError, OPERATIONAL_SERVICE, OperationalTxt,
    VendorProduct, operational_instance_name, random_instance_name, rotating_device_id,
};
use crate::responder::ServiceSpec;

/// The shortest announcement (CORE-5.4.2.3.1-003).
pub const MIN_ANNOUNCEMENT: Duration = Duration::from_secs(3 * 60);
/// The longest announcement (CORE-5.4.2.3.1-001).
pub const MAX_ANNOUNCEMENT: Duration = Duration::from_secs(15 * 60);
/// The longest Extended Announcement, in total (5.4.2.3.3).
pub const MAX_EXTENDED_ANNOUNCEMENT: Duration = Duration::from_secs(48 * 3600);

/// Extended Discovery: advertising the Commissionable Node service while
/// not in Commissioning Mode (4.3.1.2). The customer can disable it or
/// give it a timeout, as the spec requires a Commissionee to offer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExtendedDiscovery {
    /// Not advertised outside Commissioning Mode: the default the spec
    /// recommends (4.3.1.2).
    #[default]
    Disabled,
    /// Advertised outside Commissioning Mode, for at most `timeout` after
    /// Commissioning Mode ends, or for ever without one.
    Enabled {
        /// How long Extended Discovery lasts.
        timeout: Option<Duration>,
    },
}

/// How long the Commissionable Node service is announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnouncementConfig {
    /// The announcement duration, from 3 to 15 minutes.
    pub duration: Duration,
    /// Extended Announcement: keep announcing while in Commissioning Mode
    /// past `duration`, without Vendor ID, Product ID or Extended Data,
    /// for at most this long in total (5.4.2.3.3). `None` turns it off.
    pub extended_announcement: Option<Duration>,
    /// Extended Discovery.
    pub extended_discovery: ExtendedDiscovery,
}

impl Default for AnnouncementConfig {
    /// Fifteen minutes of announcement, no Extended Announcement and no
    /// Extended Discovery.
    fn default() -> Self {
        Self {
            duration: MAX_ANNOUNCEMENT,
            extended_announcement: None,
            extended_discovery: ExtendedDiscovery::Disabled,
        }
    }
}

/// What a Commissionee advertises about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommissionableIdentity {
    /// The 12-bit discriminator.
    pub discriminator: u16,
    /// VP, if the vendor publishes it.
    pub vendor_product: Option<VendorProduct>,
    /// DT.
    pub device_type: Option<u32>,
    /// DN, if the customer has not disabled it.
    pub device_name: Option<String>,
    /// PH while in Commissioning Mode.
    pub pairing_hint: Option<u32>,
    /// PH in Extended Discovery, which then needs it (4.3.1.11).
    pub pairing_hint_extended: Option<u32>,
    /// PI.
    pub pairing_instruction: Option<String>,
    /// JF.
    pub joint_fabric: Option<u8>,
    /// The common keys.
    pub common: CommonTxt,
    /// The persistent unique ID for the Rotating Device Identifier; `None`
    /// publishes no RI.
    pub rotating_unique_id: Option<Vec<u8>>,
}

/// Why a [`CommissionableAdvertiser`] could not be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvertiseError {
    /// The announcement duration is outside 3 to 15 minutes, or the
    /// Extended Announcement outside the duration to 48 hours.
    Duration,
    /// Extended Discovery without the PH it needs (4.3.1.11).
    PairingHint,
    /// A rotating unique ID shorter than 128 bits (CORE-5.4.2.3.3-014).
    RotatingUniqueId,
    /// The TXT record would be invalid.
    Txt(MatterTxtError),
}

impl std::fmt::Display for AdvertiseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Duration => f.write_str("announcement duration out of range"),
            Self::PairingHint => f.write_str("Extended Discovery needs a pairing hint"),
            Self::RotatingUniqueId => f.write_str("rotating unique ID shorter than 128 bits"),
            Self::Txt(e) => write!(f, "TXT: {e}"),
        }
    }
}

impl std::error::Error for AdvertiseError {}

/// Decides what the Commissionable Node service holds, and when.
pub struct CommissionableAdvertiser {
    config: AnnouncementConfig,
    identity: CommissionableIdentity,
    mode: CommissioningMode,
    instance: String,
    counter: u16,
    /// When the current announcement began, in Commissioning Mode.
    announcing_since: Option<Instant>,
    /// When Extended Discovery began, outside it.
    extended_since: Option<Instant>,
    drbg: Drbg,
}

impl CommissionableAdvertiser {
    /// An advertiser at boot, not in Commissioning Mode, with a fresh
    /// instance name (CORE-4.3.1-002). `counter` is the persisted
    /// Rotating Device Identifier lifetime counter.
    pub fn new(
        config: AnnouncementConfig,
        identity: CommissionableIdentity,
        counter: u16,
        now: Instant,
        mut drbg: Drbg,
    ) -> Result<Self, AdvertiseError> {
        if !(MIN_ANNOUNCEMENT..=MAX_ANNOUNCEMENT).contains(&config.duration)
            || config
                .extended_announcement
                .is_some_and(|e| e < config.duration || e > MAX_EXTENDED_ANNOUNCEMENT)
        {
            return Err(AdvertiseError::Duration);
        }
        if matches!(config.extended_discovery, ExtendedDiscovery::Enabled { .. })
            && identity.pairing_hint_extended.is_none()
        {
            return Err(AdvertiseError::PairingHint);
        }
        if identity
            .rotating_unique_id
            .as_ref()
            .is_some_and(|u| u.len() < crate::matter::MIN_ROTATING_UNIQUE_ID_LEN)
        {
            return Err(AdvertiseError::RotatingUniqueId);
        }
        let instance = random_instance_name(&mut drbg);
        let mut a = Self {
            config,
            identity,
            mode: CommissioningMode::Off,
            instance,
            counter,
            announcing_since: None,
            extended_since: None,
            drbg,
        };
        // Check both forms of the record now, so later calls cannot fail.
        a.txt(CommissioningMode::Basic, false)
            .to_txt()
            .map_err(AdvertiseError::Txt)?;
        if matches!(config.extended_discovery, ExtendedDiscovery::Enabled { .. }) {
            a.txt(CommissioningMode::Off, false)
                .to_txt()
                .map_err(AdvertiseError::Txt)?;
            a.commence(now);
            a.extended_since = Some(now);
        }
        Ok(a)
    }

    /// Advertising commences: the Rotating Device Identifier rotates
    /// (CORE-5.4.2.3.3-010, -017).
    fn commence(&mut self, _now: Instant) {
        if self.identity.rotating_unique_id.is_some() {
            self.counter = self.counter.wrapping_add(1);
        }
    }

    /// Enters Commissioning Mode: a new instance name (CORE-4.3.1-003)
    /// and a new announcement.
    pub fn enter_commissioning(&mut self, mode: CommissioningMode, now: Instant) {
        if mode == CommissioningMode::Off {
            return self.leave_commissioning(now);
        }
        self.mode = mode;
        self.instance = random_instance_name(&mut self.drbg);
        self.announcing_since = Some(now);
        self.extended_since = None;
        self.commence(now);
    }

    /// Leaves Commissioning Mode. With Extended Discovery enabled the
    /// service stays, with CM=0, under the same instance name.
    pub fn leave_commissioning(&mut self, now: Instant) {
        self.mode = CommissioningMode::Off;
        self.announcing_since = None;
        if matches!(
            self.config.extended_discovery,
            ExtendedDiscovery::Enabled { .. }
        ) {
            self.extended_since = Some(now);
            self.commence(now);
        } else {
            self.extended_since = None;
        }
    }

    /// Changes the Extended Discovery setting, as the customer may.
    pub fn set_extended_discovery(&mut self, setting: ExtendedDiscovery, now: Instant) {
        if setting != ExtendedDiscovery::Disabled && self.identity.pairing_hint_extended.is_none() {
            return;
        }
        self.config.extended_discovery = setting;
        if self.mode == CommissioningMode::Off {
            self.extended_since = (setting != ExtendedDiscovery::Disabled).then_some(now);
        }
    }

    /// Sets or clears DN. The name is the customer's to edit and to turn
    /// off (CORE-4.3.1.9-002, -003); none is published unless given.
    pub fn set_device_name(&mut self, name: Option<String>) -> Result<(), AdvertiseError> {
        if name
            .as_ref()
            .is_some_and(|n| n.len() > crate::matter::MAX_DEVICE_NAME_LEN)
        {
            return Err(AdvertiseError::Txt(MatterTxtError::DeviceName));
        }
        self.identity.device_name = name;
        Ok(())
    }

    /// Replaces the session parameter keys (SII, SAI, SAT and ICD) the
    /// records carry, as an intermittently connected node does when its
    /// operating mode or intervals change (Core 9.15.1.6). Refused when
    /// a value is out of range; the old keys stay then.
    pub fn set_common(&mut self, common: crate::matter::CommonTxt) -> Result<(), AdvertiseError> {
        let old = self.identity.common;
        self.identity.common = common;
        if let Err(e) = self.txt(CommissioningMode::Basic, false).to_txt() {
            self.identity.common = old;
            return Err(AdvertiseError::Txt(e));
        }
        Ok(())
    }

    /// The current instance name.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// The Rotating Device Identifier lifetime counter, to persist.
    pub fn rotation_counter(&self) -> u16 {
        self.counter
    }

    /// The Commissioning Mode.
    pub fn mode(&self) -> CommissioningMode {
        self.mode
    }

    fn txt(&self, mode: CommissioningMode, private: bool) -> CommissionableTxt {
        let id = &self.identity;
        CommissionableTxt {
            discriminator: Some(id.discriminator),
            vendor_product: if private { None } else { id.vendor_product },
            mode,
            device_type: id.device_type,
            device_name: id.device_name.clone(),
            rotating_id: if private {
                None
            } else {
                id.rotating_unique_id
                    .as_ref()
                    .and_then(|u| rotating_device_id(u, self.counter))
                    .map(|r| r.to_vec())
            },
            pairing_hint: if mode == CommissioningMode::Off {
                id.pairing_hint_extended
            } else {
                id.pairing_hint
            },
            pairing_instruction: id.pairing_instruction.clone(),
            joint_fabric: if private { None } else { id.joint_fabric },
            common: id.common,
        }
    }

    /// What to publish at `now`, or `None` to publish nothing.
    pub fn current(&self, now: Instant) -> Option<CommissionableTxt> {
        if self.mode != CommissioningMode::Off {
            let elapsed = now.saturating_duration_since(self.announcing_since?);
            if elapsed < self.config.duration {
                return Some(self.txt(self.mode, false));
            }
            // Past the announcement: only Extended Announcement goes on,
            // with Vendor ID, Product ID and Extended Data left out
            // (CORE-5.4.2.3.3-002). JF needs VP, so it goes too.
            return self
                .config
                .extended_announcement
                .is_some_and(|total| elapsed < total)
                .then(|| self.txt(self.mode, true));
        }
        let since = self.extended_since?;
        match self.config.extended_discovery {
            ExtendedDiscovery::Enabled { timeout } => timeout
                .is_none_or(|t| now.saturating_duration_since(since) < t)
                .then(|| self.txt(CommissioningMode::Off, false)),
            ExtendedDiscovery::Disabled => None,
        }
    }

    /// The service to publish at `now` on `port`, or `None`.
    pub fn service(&self, port: u16, now: Instant) -> Option<ServiceSpec> {
        let txt = self.current(now)?;
        Some(ServiceSpec {
            instance: self.instance.clone(),
            service: COMMISSIONABLE_SERVICE.into(),
            subtypes: txt.subtypes(),
            port,
            // Checked when the advertiser was made.
            txt: txt.to_txt().unwrap_or_default(),
        })
    }

    /// The next time after `now` at which [`current`](Self::current) may
    /// change by itself: the end of the announcement, of Extended
    /// Announcement or of Extended Discovery.
    pub fn next_change_after(&self, now: Instant) -> Option<Instant> {
        let mut b = Vec::new();
        if self.mode != CommissioningMode::Off {
            let since = self.announcing_since?;
            b.push(since + self.config.duration);
            if let Some(total) = self.config.extended_announcement {
                b.push(since + total);
            }
        } else if let (ExtendedDiscovery::Enabled { timeout: Some(t) }, Some(s)) =
            (self.config.extended_discovery, self.extended_since)
        {
            b.push(s + t);
        }
        b.into_iter().filter(|t| *t > now).min()
    }
}

/// The Device Commissioning Flow (5.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommissioningFlow {
    /// Standard Commissioning Flow.
    Standard,
    /// User-intent Commissioning Flow.
    UserIntent,
    /// Custom Commissioning Flow.
    Custom,
}

/// Whether a device enters Commissioning Mode and starts announcing by
/// itself at power-on (5.4.2.2): only an uncommissioned device using the
/// Standard Commissioning Flow does (CORE-5.4.2.2-001, -005, -006), and
/// not a lock or barrier access device, which should not
/// (CORE-5.4.2.2-007) and should use another flow (CORE-5.4.2.2-008).
/// Announcing then has the limits of [`AnnouncementConfig`]
/// (CORE-5.4.2.2-009).
pub fn announces_at_power_on(
    flow: CommissioningFlow,
    commissioned: bool,
    lock_or_barrier: bool,
) -> bool {
    !commissioned && flow == CommissioningFlow::Standard && !lock_or_barrier
}

/// The Operational Discovery service of a Node on one fabric (4.3.2).
pub fn operational_service(
    compressed_fabric_id: u64,
    node_id: u64,
    port: u16,
    txt: &OperationalTxt,
) -> Result<ServiceSpec, MatterTxtError> {
    Ok(ServiceSpec {
        instance: operational_instance_name(compressed_fabric_id, node_id),
        service: OPERATIONAL_SERVICE.into(),
        subtypes: txt.subtypes(compressed_fabric_id),
        port,
        txt: txt.to_txt()?,
    })
}

/// The Commissioner Discovery service (4.3.3). Its port must differ from
/// every other Matter service's (CORE-4.3.3-003), which the responder
/// checks.
pub fn commissioner_service(
    instance: String,
    port: u16,
    txt: &CommissionerTxt,
) -> Result<ServiceSpec, MatterTxtError> {
    Ok(ServiceSpec {
        instance,
        service: COMMISSIONER_SERVICE.into(),
        subtypes: txt.subtypes(),
        port,
        txt: txt.to_txt()?,
    })
}
