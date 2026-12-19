//! Discovery as a commissioner (4.3, 5.4.3): which transports to search
//! on, the DNS-SD names to browse for a given Onboarding Payload, matching
//! Commissionable Node records against it, the pairing hint as guidance
//! for the user, operational records awaiting CommissioningComplete, and
//! this commissioner's own Commissioner Discovery service with the privacy
//! controls the customer must have.

use std::net::SocketAddrV6;
use std::time::Instant;

use weft_dnssd::matter::{PH_MAY_USE_PI, PH_NEEDS_PI, service_name, subtype_name};
use weft_dnssd::{
    CommissionableTxt, CommissionerTxt, CommissioningMode, Name, OperationalTxt, ResolvedService,
    ServiceSpec, VendorProduct,
};
use weft_onboarding::{Capabilities, ManualCode, Payload};

/// The Commissionable Node service type.
pub const COMMISSIONABLE: &str = "_matterc._udp";
/// The Operational service type.
pub const OPERATIONAL: &str = "_matter._tcp";

/// A discovery transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// DNS-SD on an IP network.
    DnsSd,
    /// BLE advertisements.
    Ble,
    /// Wi-Fi Public Action Frames.
    WiFiPaf,
    /// NFC.
    Nfc,
}

/// The transports this commissioner has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnTransports {
    /// A BLE interface.
    pub ble: bool,
    /// A Wi-Fi interface able to do PAF.
    pub wifi_paf: bool,
    /// An NFC interface.
    pub nfc: bool,
}

/// The transports to discover on: those both sides support when the
/// payload's Discovery Capabilities are known, otherwise every one this
/// commissioner has. DNS-SD on IP is always among them.
pub fn transports(device: Option<Capabilities>, own: OwnTransports) -> Vec<Transport> {
    let mut v = vec![Transport::DnsSd];
    let has = |c: Capabilities| device.is_none_or(|d| d.contains(c));
    if own.ble && has(Capabilities::BLE) {
        v.push(Transport::Ble);
    }
    if own.wifi_paf && has(Capabilities::WIFI_PAF) {
        v.push(Transport::WiFiPaf);
    }
    // NFC is a tap, not a search: only when the payload says so.
    if own.nfc && device.is_some_and(|d| d.contains(Capabilities::NFC)) {
        v.push(Transport::Nfc);
    }
    v
}

/// What identifies the device being looked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discriminator {
    /// The full 12 bits (QR code, NFC).
    Long(u16),
    /// The upper 4 bits (Manual Pairing Code).
    Short(u8),
}

/// A search for one commissionee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    /// The discriminator.
    pub discriminator: Discriminator,
    /// Vendor ID and Product ID, when the payload carries them.
    pub vendor_product: Option<(u16, u16)>,
}

impl Filter {
    /// The filter for a QR code or NFC payload.
    pub fn from_payload(p: &Payload) -> Self {
        Self {
            discriminator: Discriminator::Long(p.discriminator.value()),
            vendor_product: (p.vendor_id != 0).then_some((p.vendor_id, p.product_id)),
        }
    }

    /// The filter for a Manual Pairing Code.
    pub fn from_manual(c: &ManualCode) -> Self {
        Self {
            discriminator: Discriminator::Short(c.short_discriminator),
            vendor_product: c.vendor_product,
        }
    }

    /// The subtype to browse: `_L<d>` or `_S<d>` of `_matterc._udp`.
    pub fn browse_name(&self) -> Name {
        let service = service_name(COMMISSIONABLE);
        let sub = match self.discriminator {
            Discriminator::Long(d) => format!("_L{d}"),
            Discriminator::Short(d) => format!("_S{d}"),
        };
        subtype_name(&sub, &service).expect("valid subtype")
    }

    /// Whether a Commissionable Node record is the device: the
    /// discriminator matches, it is in commissioning mode, and its VP, if
    /// any, agrees with the payload's.
    pub fn matches(&self, txt: &CommissionableTxt) -> bool {
        let d_ok = match (self.discriminator, txt.discriminator) {
            (Discriminator::Long(d), Some(x)) => d == x,
            (Discriminator::Short(d), Some(x)) => u16::from(d) == x >> 8,
            _ => false,
        };
        let vp_ok = match (self.vendor_product, txt.vendor_product) {
            (
                Some((v, p)),
                Some(VendorProduct {
                    vendor_id,
                    product_id,
                }),
            ) => v == vendor_id && product_id.is_none_or(|x| x == p),
            _ => true,
        };
        d_ok && vp_ok && txt.mode != CommissioningMode::Off
    }
}

/// A resolved Commissionable Node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commissionable {
    /// The instance name label.
    pub instance: String,
    /// Where it listens.
    pub addresses: Vec<SocketAddrV6>,
    /// Its TXT record.
    pub txt: CommissionableTxt,
}

impl Commissionable {
    /// From a resolved `_matterc._udp` instance.
    pub fn from_resolved(r: &ResolvedService) -> Self {
        Self {
            instance: r.instance_label(),
            addresses: r
                .addresses
                .iter()
                .map(|a| SocketAddrV6::new(*a.ip(), r.port, 0, a.scope_id()))
                .collect(),
            txt: CommissionableTxt::parse(&r.txt),
        }
    }

    /// The guidance for putting it into commissioning mode.
    pub fn guidance(&self) -> Guidance {
        Guidance::new(
            self.txt.pairing_hint.unwrap_or(0),
            self.txt.pairing_instruction.as_deref(),
        )
    }
}

/// A step the user can take to put a device into the target state, from
/// the Pairing and Reset Hint Values of Table 5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingStep {
    /// Power cycle the device.
    PowerCycle,
    /// Follow the manufacturer's URL or app (from the ledger's
    /// CommissioningCustomFlowUrl).
    ManufacturerUrl,
    /// Use an administrator that already commissioned it.
    Administrator,
    /// Use the device's settings menu.
    SettingsMenu,
    /// Follow the custom instruction text.
    CustomInstruction(String),
    /// See the device manual (the ledger's UserManualUrl).
    DeviceManual,
    /// Press the reset button.
    PressReset,
    /// Press the reset button while applying power.
    PressResetWithPower,
    /// Hold the reset button for N seconds.
    PressResetSeconds(Option<u32>),
    /// Hold the reset button until the light blinks (light details, if
    /// given).
    PressResetUntilBlink(Option<String>),
    /// Hold the reset button for N seconds while applying power.
    PressResetSecondsWithPower(Option<u32>),
    /// Hold the reset button until the light blinks while applying power.
    PressResetUntilBlinkWithPower(Option<String>),
    /// Press the reset button N times.
    PressResetTimes(Option<u32>),
    /// Press the setup button.
    PressSetup,
    /// Press the setup button while applying power.
    PressSetupWithPower,
    /// Hold the setup button for N seconds.
    PressSetupSeconds(Option<u32>),
    /// Hold the setup button until the light blinks.
    PressSetupUntilBlink(Option<String>),
    /// Hold the setup button for N seconds while applying power.
    PressSetupSecondsWithPower(Option<u32>),
    /// Hold the setup button until the light blinks while applying power.
    PressSetupUntilBlinkWithPower(Option<String>),
    /// Press the setup button N times.
    PressSetupTimes(Option<u32>),
    /// Power cycle N times: N, minimum on-time X, window Y, blinks Z.
    PowerCycleTimes {
        /// N.
        times: Option<u32>,
        /// X seconds on each time (0: unspecified).
        on_seconds: u32,
        /// Within Y seconds (0: unspecified).
        within_seconds: u32,
        /// Blinks Z times when detected (0: unspecified).
        blinks: u32,
    },
    /// Hold a button for N seconds, the device blinks Z times; buttons as
    /// CEC key code expressions.
    PressButtonSeconds {
        /// N.
        seconds: Option<u32>,
        /// Z.
        blinks: u32,
        /// A.
        buttons: Option<String>,
    },
    /// Power cycle until the device blinks: X seconds on, Y seconds off,
    /// Z blinks, in colour M, starting from state N.
    PowerCycleUntilIndication {
        /// X seconds on each time (0: unspecified).
        on_seconds: u32,
        /// Y seconds off each time (0: unspecified).
        off_seconds: u32,
        /// Blinks Z times when detected (0: unspecified).
        blinks: u32,
        /// M, the colour of the blinks, if given.
        color: Option<String>,
        /// N: whether the sequence starts from the ON state (the default).
        starts_on: bool,
    },
    /// A bit this commissioner does not know, from a newer specification.
    Unknown(u8),
}

/// The guidance from a PH bitmap and its PI text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guidance {
    /// Each method, in bit order.
    pub steps: Vec<PairingStep>,
}

impl Guidance {
    /// Reads PH and PI.
    pub fn new(ph: u32, pi: Option<&str>) -> Self {
        let n = || pi.and_then(|s| s.parse().ok());
        let text = || pi.map(str::to_owned);
        let fields = |i: usize| -> u32 {
            pi.and_then(|s| s.split(',').nth(i))
                .and_then(|x| x.parse().ok())
                .unwrap_or(0)
        };
        let mut steps = Vec::new();
        for bit in 0..32u8 {
            if ph & (1 << bit) == 0 {
                continue;
            }
            steps.push(match bit {
                0 => PairingStep::PowerCycle,
                1 => PairingStep::ManufacturerUrl,
                2 => PairingStep::Administrator,
                3 => PairingStep::SettingsMenu,
                4 => PairingStep::CustomInstruction(pi.unwrap_or_default().to_owned()),
                5 => PairingStep::DeviceManual,
                6 => PairingStep::PressReset,
                7 => PairingStep::PressResetWithPower,
                8 => PairingStep::PressResetSeconds(n()),
                9 => PairingStep::PressResetUntilBlink(text()),
                10 => PairingStep::PressResetSecondsWithPower(n()),
                11 => PairingStep::PressResetUntilBlinkWithPower(text()),
                12 => PairingStep::PressResetTimes(n()),
                13 => PairingStep::PressSetup,
                14 => PairingStep::PressSetupWithPower,
                15 => PairingStep::PressSetupSeconds(n()),
                16 => PairingStep::PressSetupUntilBlink(text()),
                17 => PairingStep::PressSetupSecondsWithPower(n()),
                18 => PairingStep::PressSetupUntilBlinkWithPower(text()),
                19 => PairingStep::PressSetupTimes(n()),
                20 => PairingStep::PowerCycleTimes {
                    times: pi
                        .and_then(|s| s.split(',').next())
                        .and_then(|x| x.parse().ok()),
                    on_seconds: fields(1),
                    within_seconds: fields(2),
                    blinks: fields(3),
                },
                21 => PairingStep::PressButtonSeconds {
                    seconds: pi
                        .and_then(|s| s.split(',').next())
                        .and_then(|x| x.parse().ok()),
                    blinks: fields(1),
                    buttons: pi
                        .and_then(|s| s.split(',').nth(2))
                        .filter(|a| !a.is_empty())
                        .map(str::to_owned),
                },
                22 => {
                    let part = |i: usize| pi.and_then(|s| s.split(',').nth(i)).map(str::trim);
                    PairingStep::PowerCycleUntilIndication {
                        on_seconds: fields(0),
                        off_seconds: fields(1),
                        blinks: fields(2),
                        color: part(3)
                            .filter(|m| !m.is_empty() && *m != "0")
                            .map(str::to_owned),
                        starts_on: !part(4).is_some_and(|n| n.eq_ignore_ascii_case("OFF")),
                    }
                }
                b => PairingStep::Unknown(b),
            });
        }
        Self { steps }
    }

    /// Whether the PI text is needed or used by the bits present.
    pub fn uses_instruction(ph: u32) -> bool {
        ph & (PH_NEEDS_PI | PH_MAY_USE_PI) != 0
    }

    /// Whether any bit is one this commissioner does not understand, so
    /// that other sources (the ledger's user manual) should be offered.
    pub fn has_unknown(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s, PairingStep::Unknown(_)))
    }
}

/// The name of the `_IC` subtype of the Operational service: nodes
/// waiting for CommissioningComplete.
pub fn incomplete_commissioning_name() -> Name {
    subtype_name("_IC", &service_name(OPERATIONAL)).expect("valid subtype")
}

/// The Operational instance name of a node, in `.local`.
pub fn operational_name(compressed_fabric_id: u64, node_id: u64) -> Name {
    service_name(OPERATIONAL)
        .prepend(
            weft_dnssd::matter::operational_instance_name(compressed_fabric_id, node_id).as_bytes(),
        )
        .expect("valid instance")
}

/// A resolved Operational instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operational {
    /// Compressed Fabric ID.
    pub compressed_fabric_id: u64,
    /// Node ID.
    pub node_id: u64,
    /// Where it listens.
    pub addresses: Vec<SocketAddrV6>,
    /// Its TXT record.
    pub txt: OperationalTxt,
}

impl Operational {
    /// From a resolved `_matter._tcp` instance.
    pub fn from_resolved(r: &ResolvedService) -> Option<Self> {
        let (c, n) = weft_dnssd::matter::parse_operational_instance_name(&r.instance_label())?;
        Some(Self {
            compressed_fabric_id: c,
            node_id: n,
            addresses: r
                .addresses
                .iter()
                .map(|a| SocketAddrV6::new(*a.ip(), r.port, 0, a.scope_id()))
                .collect(),
            txt: OperationalTxt::parse(&r.txt),
        })
    }

    /// Whether the node says it is waiting for CommissioningComplete.
    pub fn awaiting_completion(&self) -> bool {
        self.txt.incomplete_commissioning == Some(true)
    }
}

/// This commissioner's Commissioner Discovery service (4.3.3) and the
/// customer's privacy controls over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommissionerAdvertisement {
    /// The instance name.
    pub instance: String,
    /// The UDP port for User Directed Commissioning, apart from every
    /// other Matter service's.
    pub port: u16,
    /// The TXT keys.
    pub txt: CommissionerTxt,
    /// Whether the customer allows the service at all.
    pub enabled: bool,
    /// When the customer's timeout ends the service.
    pub until: Option<Instant>,
    /// Whether the customer allows the DN key.
    pub include_name: bool,
}

impl CommissionerAdvertisement {
    /// The service to publish at `now`, or `None` when disabled or past
    /// the timeout.
    pub fn service(&self, now: Instant) -> Option<ServiceSpec> {
        if !self.enabled || self.until.is_some_and(|u| now >= u) {
            return None;
        }
        let mut txt = self.txt.clone();
        if !self.include_name {
            txt.device_name = None;
        }
        weft_dnssd::commissioner_service(self.instance.clone(), self.port, &txt).ok()
    }
}
