//! What the diagnostics and localization clusters report (Core 11.3 to
//! 11.5, 11.12, 11.13, 11.16): the node's own counts, kept here, and what
//! the host tells it about the platform.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// BootReasonEnum (11.12.5.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BootReason {
    /// The reason is not known.
    #[default]
    Unspecified = 0,
    /// A power cycle by the user.
    PowerOnReboot = 1,
    /// A brown-out of the power supply.
    BrownOutReset = 2,
    /// A software watchdog.
    SoftwareWatchdogReset = 3,
    /// A hardware watchdog.
    HardwareWatchdogReset = 4,
    /// A completed software update.
    SoftwareUpdateCompleted = 5,
    /// A software-initiated reboot.
    SoftwareReset = 6,
}

/// InterfaceTypeEnum (11.12.5.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InterfaceType {
    /// Of an unspecified type.
    #[default]
    Unspecified = 0,
    /// Wi-Fi.
    WiFi = 1,
    /// Ethernet.
    Ethernet = 2,
    /// Cellular.
    Cellular = 3,
    /// Thread.
    Thread = 4,
}

/// A network interface as the host sees it (11.12.5.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkInterface {
    /// Its name, at most 32 bytes, distinct from the others'.
    pub name: String,
    /// Whether it is up and has an address. The node reports it
    /// operational when it also advertises itself on it (IsOperational).
    pub up: bool,
    /// Whether off-premise services the node uses are reachable over
    /// IPv4; `None` when it uses none or does not know.
    pub off_premise_ipv4: Option<bool>,
    /// The same over IPv6.
    pub off_premise_ipv6: Option<bool>,
    /// The link-layer address, wire order: 6 bytes for 802.3, 8 for
    /// 802.15.4.
    pub hardware_address: Vec<u8>,
    /// IPv4 addresses, at most 4 reported.
    pub ipv4: Vec<[u8; 4]>,
    /// Unicast IPv6 addresses, the link-local one included; at most 8
    /// reported, never a multicast group.
    pub ipv6: Vec<[u8; 16]>,
    /// The interface type.
    pub kind: InterfaceType,
}

/// The fault sets of 11.12.6.6 to 11.12.6.8, as enum values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Faults {
    /// HardwareFaultEnum values (at most 11).
    pub hardware: Vec<u8>,
    /// RadioFaultEnum values (at most 7).
    pub radio: Vec<u8>,
    /// NetworkFaultEnum values (at most 4).
    pub network: Vec<u8>,
}

/// One kind of fault (11.12.6.6 to 11.12.6.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// HardwareFaultEnum, 0 to 10.
    Hardware,
    /// RadioFaultEnum, 0 to 6.
    Radio,
    /// NetworkFaultEnum, 0 to 3.
    Network,
}

impl FaultKind {
    /// The largest value of the enum: also the list's maximum length less
    /// one.
    pub fn max(self) -> u8 {
        match self {
            Self::Hardware => 10,
            Self::Radio => 6,
            Self::Network => 3,
        }
    }
}

impl Faults {
    /// The set of one kind.
    pub fn of(&self, kind: FaultKind) -> &[u8] {
        match kind {
            FaultKind::Hardware => &self.hardware,
            FaultKind::Radio => &self.radio,
            FaultKind::Network => &self.network,
        }
    }

    /// Replaces the set of one kind with `current`, without duplicates or
    /// unknown values; the previous set when it changed.
    pub fn set(&mut self, kind: FaultKind, current: &[u8]) -> Option<Vec<u8>> {
        let mut now: Vec<u8> = Vec::new();
        for f in current {
            if *f <= kind.max() && !now.contains(f) {
                now.push(*f);
            }
        }
        let slot = match kind {
            FaultKind::Hardware => &mut self.hardware,
            FaultKind::Radio => &mut self.radio,
            FaultKind::Network => &mut self.network,
        };
        let mut a = slot.clone();
        let mut b = now.clone();
        a.sort();
        b.sort();
        if a == b {
            return None;
        }
        Some(std::mem::replace(slot, now))
    }
}

/// Interaction Model load (11.12.5.7). Counts clamp at their maximum.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Load {
    /// The fabric of each active subscription.
    pub subscriptions: Vec<u8>,
    /// Subscriptions established since start-up.
    pub established: u32,
    /// IM messages sent since start-up, retransmissions not counted.
    pub sent: u32,
    /// IM messages received since start-up, duplicates not counted.
    pub received: u32,
}

/// One thread's metrics (11.13.5.1), as the host gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadMetrics {
    /// A per-thread ID, constant while the thread lives.
    pub id: u64,
    /// Its name, at most 8 bytes reported.
    pub name: Option<String>,
    /// Stack bytes not in use now.
    pub stack_free_current: Option<u32>,
    /// Stack bytes allocated.
    pub stack_size: Option<u32>,
}

/// Software metrics (11.13.6), as the host gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SoftwareMetrics {
    /// Each active thread.
    pub threads: Vec<ThreadMetrics>,
    /// Heap bytes free for allocation.
    pub heap_free: u64,
    /// Heap bytes in use.
    pub heap_used: u64,
}

/// Software metrics with the watermarks the node keeps over them
/// (11.13.6.4, 11.13.5.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Software {
    /// The host's last metrics.
    pub metrics: SoftwareMetrics,
    /// The largest heap use since start-up or ResetWatermarks.
    pub heap_high: u64,
    /// The least free stack of each thread since start-up or
    /// ResetWatermarks, by thread ID.
    pub stack_free_min: BTreeMap<u64, u32>,
}

impl Software {
    /// New metrics: the watermarks move with them.
    pub fn update(&mut self, m: SoftwareMetrics) {
        self.heap_high = self.heap_high.max(m.heap_used);
        self.stack_free_min
            .retain(|id, _| m.threads.iter().any(|t| t.id == *id));
        for t in &m.threads {
            if let Some(free) = t.stack_free_current {
                let e = self.stack_free_min.entry(t.id).or_insert(free);
                *e = (*e).min(free);
            }
        }
        self.metrics = m;
    }

    /// ResetWatermarks (11.13.7.1).
    pub fn reset_watermarks(&mut self) {
        self.heap_high = self.metrics.heap_used;
        self.stack_free_min = self
            .metrics
            .threads
            .iter()
            .filter_map(|t| t.stack_free_current.map(|f| (t.id, f)))
            .collect();
    }
}

/// PHYRateEnum (11.16.5.1), from a speed in Mbit/s.
pub fn phy_rate(mbps: u64) -> Option<u8> {
    let rates = [
        10, 100, 1_000, 2_500, 5_000, 10_000, 40_000, 100_000, 200_000, 400_000,
    ];
    rates.iter().position(|r| *r == mbps).map(|i| i as u8)
}

/// An Ethernet interface's state and counters, as the host reads them;
/// counters are the interface's own, from whenever it started counting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EthernetStats {
    /// PHYRateEnum; `None` when not configured or operational.
    pub phy_rate: Option<u8>,
    /// Full duplex; `None` when not configured or operational.
    pub full_duplex: Option<bool>,
    /// Carrier detect; `None` when not configured or operational.
    pub carrier: Option<bool>,
    /// Packets received.
    pub rx: u64,
    /// Packets sent.
    pub tx: u64,
    /// Failed transmissions.
    pub tx_errors: u64,
    /// Collisions.
    pub collisions: u64,
    /// Packets dropped for lack of buffers.
    pub overruns: u64,
    /// How many times the link went up or down since the interface
    /// started counting: a change is a reset of the interface.
    pub carrier_changes: u64,
}

/// The Ethernet counters as the cluster reports them: from 0 at start-up
/// and at ResetCounts (11.16.6.3 to 11.16.6.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ethernet {
    /// The host's last reading.
    pub stats: EthernetStats,
    /// The counters at start-up or the last ResetCounts; `None` until the
    /// first reading.
    pub base: Option<EthernetStats>,
    /// When the interface last reset, as far as the node knows: start-up,
    /// or the last reading that showed the link change or the counters
    /// start again.
    pub reset_at: Option<Instant>,
}

impl Ethernet {
    /// A new reading. A counter that went back (the interface restarted
    /// counting) counts from 0 again.
    pub fn update(&mut self, s: EthernetStats, now: Instant) {
        let first = self.base.is_none();
        let base = self.base.get_or_insert_with(|| s.clone());
        let mut restarted = false;
        let mut fix = |b: &mut u64, v: u64| {
            if v < *b {
                *b = 0;
                restarted = true;
            }
        };
        fix(&mut base.rx, s.rx);
        fix(&mut base.tx, s.tx);
        fix(&mut base.tx_errors, s.tx_errors);
        fix(&mut base.collisions, s.collisions);
        fix(&mut base.overruns, s.overruns);
        if !first && (restarted || s.carrier_changes != self.stats.carrier_changes) {
            self.reset_at = Some(now);
        }
        self.stats = s;
    }

    /// TimeSinceReset, in minutes (11.16.6.9).
    pub fn minutes_since_reset(&self, boot: Instant, now: Instant) -> u64 {
        now.saturating_duration_since(self.reset_at.unwrap_or(boot))
            .as_secs()
            / 60
    }

    /// The counts since start-up or ResetCounts: received, sent, transmit
    /// errors, collisions, overruns.
    pub fn counts(&self) -> [u64; 5] {
        let s = &self.stats;
        let b = self.base.clone().unwrap_or_else(|| s.clone());
        [
            s.rx.saturating_sub(b.rx),
            s.tx.saturating_sub(b.tx),
            s.tx_errors.saturating_sub(b.tx_errors),
            s.collisions.saturating_sub(b.collisions),
            s.overruns.saturating_sub(b.overruns),
        ]
    }

    /// ResetCounts (11.16.7.1).
    pub fn reset_counts(&mut self) {
        self.base = Some(self.stats.clone());
    }
}

/// What the node learns from the platform it runs on, when a client
/// reads it: the network interfaces, the Ethernet interface's counters
/// and the software's metrics.
pub trait Platform: Send {
    /// Every logical network interface of the node (11.12.6.1).
    fn network_interfaces(&mut self) -> Vec<NetworkInterface> {
        Vec::new()
    }

    /// The Ethernet interface Matter runs on.
    fn ethernet(&mut self) -> EthernetStats {
        EthernetStats::default()
    }

    /// The software's metrics.
    fn software(&mut self) -> SoftwareMetrics {
        SoftwareMetrics::default()
    }

    /// The diagnostic logs kept for `intent` (11.11), oldest entry first;
    /// none when there are no logs of that kind. A refusal answers the
    /// request with Busy or Denied.
    fn diagnostic_logs(&mut self, intent: LogIntent) -> Result<Vec<LogEntry>, LogRefusal> {
        let _ = intent;
        Ok(Vec::new())
    }
}

/// IntentEnum of the Diagnostic Logs cluster (11.11.4.1): why a client
/// wants the logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogIntent {
    /// EndUserSupport.
    EndUserSupport = 0,
    /// NetworkDiag.
    NetworkDiag = 1,
    /// CrashLogs.
    CrashLogs = 2,
}

/// One diagnostic log entry, as the platform keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogEntry {
    /// The entry's bytes; the node sends entries back to back.
    pub data: Vec<u8>,
    /// When it was logged, microseconds since the Matter epoch, if the
    /// platform has a wall clock.
    pub utc_us: Option<u64>,
    /// When it was logged, microseconds since the node last booted.
    pub since_boot_us: Option<u64>,
}

/// Why the platform will not give its logs now (11.11.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogRefusal {
    /// Busy: the client may ask again later.
    Busy,
    /// Denied.
    Denied,
}

/// A platform that reports nothing.
pub struct NoPlatform;

impl Platform for NoPlatform {}

/// What the Software Diagnostics cluster (11.13) reports, when present.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftwareFeatures {
    /// ThreadMetrics.
    pub threads: bool,
    /// CurrentHeapFree.
    pub heap_free: bool,
    /// CurrentHeapUsed.
    pub heap_used: bool,
    /// The Watermarks feature: CurrentHeapHighWatermark and
    /// ResetWatermarks.
    pub watermarks: bool,
}

/// What the Ethernet Network Diagnostics cluster (11.16) reports, when
/// present.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthernetFeatures {
    /// The PacketCounts feature.
    pub packet_counts: bool,
    /// The ErrorCounts feature.
    pub error_counts: bool,
    /// PHYRate.
    pub phy_rate: bool,
    /// FullDuplex.
    pub full_duplex: bool,
    /// CarrierDetect.
    pub carrier_detect: bool,
    /// TimeSinceReset.
    pub time_since_reset: bool,
}

/// The diagnostics clusters' configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagnosticsConfig {
    /// Why this start happened (11.12.6.5).
    pub boot_reason: BootReason,
    /// The EnableKey of TestEventTrigger (11.12.7.1): all zeroes, the
    /// default, unless the device is meant for certification tests.
    pub test_enable_key: [u8; 16],
    /// The EventTrigger values the application carries out.
    pub test_triggers: std::collections::BTreeSet<u64>,
    /// Software Diagnostics, when the node has it.
    pub software: Option<SoftwareFeatures>,
    /// Ethernet Network Diagnostics, when the node has it.
    pub ethernet: Option<EthernetFeatures>,
    /// Whether the node has the Diagnostic Logs cluster (11.11); the logs
    /// come from [`Platform::diagnostic_logs`].
    pub logs: bool,
}

impl DiagnosticsConfig {
    /// TestEventTriggersEnabled (11.12.6.9).
    pub fn triggers_enabled(&self) -> bool {
        self.test_enable_key != [0; 16]
    }
}

/// The diagnostics state of the node.
pub struct Diagnostics {
    /// The configuration.
    pub config: DiagnosticsConfig,
    /// The platform.
    pub platform: Box<dyn Platform>,
    /// The name of the interface the node advertises itself on.
    pub matter_interface: String,
    /// RebootCount (11.12.6.2): saved; 0 after a factory reset.
    pub reboot_count: u16,
    /// Operational seconds before this start, saved; with the time since
    /// start-up it gives TotalOperationalHours (11.12.6.4).
    pub operational_before: u64,
    /// When the node started: UpTime counts from here (11.12.6.3).
    pub boot: Instant,
    /// The moment operational time counts from in this run; moved by a
    /// factory reset.
    pub operational_since: Instant,
    /// The whole operational hours last saved.
    pub saved_hours: u64,
    /// Active faults.
    pub faults: Faults,
    /// The network interfaces as last read from the platform.
    pub interfaces: Vec<NetworkInterface>,
    /// Interaction Model load, refreshed before each IM message is handled.
    pub load: Load,
    /// Software metrics.
    pub software: Software,
    /// The Ethernet interface.
    pub ethernet: Ethernet,
    /// EventTrigger values accepted, for the application.
    pub triggers: Vec<u64>,
    /// RetrieveLogsRequests waiting for the runtime to start their BDX
    /// transfer (11.11.5.1).
    pub log_requests: Vec<crate::clusters::diagnostic_logs::Pending>,
    /// Whether a log transfer is under way; another request meanwhile is
    /// answered Busy.
    pub log_transfer: bool,
}

impl Diagnostics {
    /// The state at start-up `now`.
    pub fn new(now: Instant) -> Self {
        Self {
            config: DiagnosticsConfig::default(),
            platform: Box::new(NoPlatform),
            matter_interface: String::new(),
            reboot_count: 0,
            operational_before: 0,
            boot: now,
            operational_since: now,
            saved_hours: 0,
            faults: Faults::default(),
            interfaces: Vec::new(),
            load: Load::default(),
            software: Software::default(),
            ethernet: Ethernet::default(),
            triggers: Vec::new(),
            log_requests: Vec::new(),
            log_transfer: false,
        }
    }

    /// Seconds of operation in all, at `now`.
    pub fn operational_seconds(&self, now: Instant) -> u64 {
        self.operational_before.saturating_add(
            now.saturating_duration_since(self.operational_since)
                .as_secs(),
        )
    }

    /// TotalOperationalHours (11.12.6.4), clamped to its type.
    pub fn operational_hours(&self, now: Instant) -> u32 {
        u32::try_from(self.operational_seconds(now) / 3600).unwrap_or(u32::MAX)
    }

    /// UpTime (11.12.6.3): seconds since start-up.
    pub fn up_time(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.boot).as_secs()
    }

    /// When the next whole operational hour is reached, for saving it.
    pub fn next_hour(&self, now: Instant) -> Instant {
        let s = self.operational_seconds(now);
        now + Duration::from_secs(3600 - s % 3600)
    }

    /// Whether a whole operational hour passed since the count was last
    /// saved: it is then due to be saved again.
    pub fn hour_passed(&mut self, now: Instant) -> bool {
        let h = self.operational_seconds(now) / 3600;
        if h == self.saved_hours {
            return false;
        }
        self.saved_hours = h;
        true
    }

    /// Reads the network interfaces again; whether they changed.
    pub fn refresh_interfaces(&mut self) -> bool {
        let now = self.platform.network_interfaces();
        if now == self.interfaces {
            return false;
        }
        self.interfaces = now;
        true
    }

    /// Reads the Ethernet counters again.
    pub fn refresh_ethernet(&mut self, now: Instant) {
        let s = self.platform.ethernet();
        self.ethernet.update(s, now);
    }

    /// Reads the software metrics again.
    pub fn refresh_software(&mut self) {
        let m = self.platform.software();
        self.software.update(m);
    }

    /// Factory reset: RebootCount and TotalOperationalHours start again
    /// (11.12.6.2, 11.12.6.4); UpTime does not.
    pub fn factory_reset(&mut self, now: Instant) {
        self.reboot_count = 0;
        self.operational_before = 0;
        self.operational_since = now;
        self.saved_hours = 0;
    }
}

/// The localization settings (11.3 to 11.5), as the vendor configures
/// them; each cluster is present when its part is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalizationConfig {
    /// Localization Configuration: the supported locales (BCP47 tags, at
    /// most 32 of at most 35 bytes, no duplicates) and the default.
    pub locales: Option<(Vec<String>, String)>,
    /// Time Format Localization: the default HourFormat, and with
    /// CalendarFormat the supported calendars and the default.
    pub time_format: Option<TimeFormatConfig>,
    /// Unit Localization: with TemperatureUnit, the supported units (2 or
    /// 3) and the default.
    pub units: Option<Option<(Vec<u8>, u8)>>,
}

/// Time Format Localization's vendor settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimeFormatConfig {
    /// HourFormatEnum: 0, 1 or 255.
    pub hour_format: u8,
    /// CalendarTypeEnum values supported and the default.
    pub calendars: Option<(Vec<u8>, u8)>,
}

impl LocalizationConfig {
    /// Whether the settings meet the clusters' constraints.
    pub fn valid(&self) -> bool {
        if let Some((supported, default)) = &self.locales {
            let mut seen = std::collections::BTreeSet::new();
            if supported.is_empty()
                || supported.len() > 32
                || supported
                    .iter()
                    .any(|l| l.is_empty() || l.len() > 35 || !seen.insert(l.as_str()))
                || !supported.contains(default)
            {
                return false;
            }
        }
        if let Some(t) = &self.time_format {
            if !matches!(t.hour_format, 0 | 1 | 255) {
                return false;
            }
            if let Some((cal, d)) = &t.calendars {
                let mut seen = std::collections::BTreeSet::new();
                if cal.is_empty()
                    || cal
                        .iter()
                        .any(|c| !(*c <= 11 || *c == 255) || !seen.insert(*c))
                    || !cal.contains(d)
                {
                    return false;
                }
            }
        }
        if let Some(Some((units, d))) = &self.units {
            let mut seen = std::collections::BTreeSet::new();
            if !(2..=3).contains(&units.len())
                || units.iter().any(|u| *u > 2 || !seen.insert(*u))
                || !units.contains(d)
            {
                return false;
            }
        }
        true
    }
}

/// The localization values clients write; saved (N quality).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Localization {
    /// ActiveLocale.
    pub active_locale: String,
    /// HourFormat.
    pub hour_format: u8,
    /// ActiveCalendarType.
    pub calendar: u8,
    /// TemperatureUnit.
    pub temperature_unit: u8,
}

impl Localization {
    /// The vendor's defaults.
    pub fn defaults(c: &LocalizationConfig) -> Self {
        Self {
            active_locale: c
                .locales
                .as_ref()
                .map(|(_, d)| d.clone())
                .unwrap_or_default(),
            hour_format: c.time_format.as_ref().map_or(255, |t| t.hour_format),
            calendar: c
                .time_format
                .as_ref()
                .and_then(|t| t.calendars.as_ref())
                .map_or(255, |(_, d)| *d),
            temperature_unit: c.units.clone().flatten().map_or(1, |(_, d)| d),
        }
    }
}
