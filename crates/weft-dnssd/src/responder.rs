//! A Multicast DNS responder (RFC 6762) publishing DNS-SD services
//! (RFC 6763) on one interface.
//!
//! [`Responder`] does no I/O and reads no clock, like the message layer:
//! feed it datagrams with [`Responder::receive`] and the passing of time
//! with [`Responder::handle_timeout`]; take datagrams from
//! [`Responder::poll_transmit`] and events from [`Responder::poll_event`].
//! Every timer is one RFC 6762 sets: probing (8.1), announcing (8.3),
//! response delays (6) and the one-second rate limit (6).
//!
//! The responder owns one host name with IPv6 addresses only, so Matter's
//! SRV records point at a host with AAAA records and no A records
//! (CORE-4.3-002), and it says so with an NSEC record (RFC 6762, 6.1).

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;

use crate::matter::COMMISSIONER_SERVICE;
use crate::wire::{
    Message, Name, Question, Rdata, Record, TYPE_AAAA, TYPE_ANY, TYPE_NSEC, TYPE_SRV, TYPE_TXT,
    WireError,
};

/// The Multicast DNS port (RFC 6762, 3).
pub const MDNS_PORT: u16 = 5353;
/// The IPv6 Multicast DNS group, ff02::fb (RFC 6762, 3).
pub const MDNS_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// TTL of records holding a host name or address: SRV, AAAA and their
/// NSEC records (RFC 6762, 10).
pub const HOST_RECORD_TTL: u32 = 120;
/// TTL of other records: PTR and TXT (RFC 6762, 10).
pub const OTHER_RECORD_TTL: u32 = 4500;
/// The largest datagram sent: the IPv6 minimum MTU less the IPv6 and UDP
/// headers, so no packet relies on a larger link MTU (RFC 6762, 17).
pub const MAX_PACKET: usize = 1280 - 40 - 8;
/// The longest TTL in a legacy unicast response (RFC 6762, 6.7).
pub const LEGACY_TTL: u32 = 10;

const PROBE_INTERVAL: Duration = Duration::from_millis(250);
const PROBE_COUNT: u8 = 3;
const PROBE_DEFER: Duration = Duration::from_secs(1);
const ANNOUNCE_COUNT: u8 = 2;
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(1);
const RATE_LIMIT: Duration = Duration::from_secs(1);
const PROBE_DEFENCE_LIMIT: Duration = Duration::from_millis(250);

/// Where a datagram goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// The Multicast DNS group on this interface, port 5353.
    Multicast,
    /// One address and port.
    Unicast(SocketAddr),
}

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// Where it goes.
    pub to: Destination,
    /// The DNS message.
    pub data: Vec<u8>,
}

/// A service instance to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    /// The instance label, such as `DD200C20D25AE5F7`.
    pub instance: String,
    /// The service type, such as `_matterc._udp`.
    pub service: String,
    /// Subtype labels, such as `_L840`.
    pub subtypes: Vec<String>,
    /// The port.
    pub port: u16,
    /// The TXT strings.
    pub txt: Vec<Vec<u8>>,
}

/// Why a service could not be published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterError {
    /// A name could not be formed.
    Name(WireError),
    /// The instance is already published.
    Duplicate,
    /// A `_matterd._udp` port that another Matter service uses, or the
    /// reverse (CORE-4.3.3-003).
    CommissionerPort,
    /// No such instance.
    Unknown,
}

impl From<WireError> for RegisterError {
    fn from(e: WireError) -> Self {
        Self::Name(e)
    }
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name(e) => write!(f, "name: {e}"),
            Self::Duplicate => f.write_str("instance already published"),
            Self::CommissionerPort => {
                f.write_str("_matterd._udp needs a port no other Matter service uses")
            }
            Self::Unknown => f.write_str("no such instance"),
        }
    }
}

impl std::error::Error for RegisterError {}

/// What the responder reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponderEvent {
    /// A name passed probing and its records were announced.
    Announced(Name),
    /// Another host holds this name. For a service instance the service
    /// has been dropped and the owner picks a new instance name and
    /// publishes again (CORE-4.3.1-007); for the host name, the responder
    /// answers nothing until [`Responder::set_host`] gives a new one.
    Conflict(Name),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Probing { sent: u8, next: Instant },
    Announcing { sent: u8, next: Instant },
    Ready,
    Conflicted,
}

impl Phase {
    fn live(self) -> bool {
        matches!(self, Self::Announcing { .. } | Self::Ready)
    }

    fn due(self) -> Option<Instant> {
        match self {
            Self::Probing { next, .. } | Self::Announcing { next, .. } => Some(next),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct Service {
    spec: ServiceSpec,
    instance: Name,
    service: Name,
    subtypes: Vec<Name>,
    phase: Phase,
    /// Whether any announcement went out, so a withdrawal sends goodbyes.
    announced: bool,
    /// Whether this service's names were reprobed after a conflict.
    reprobing: bool,
}

#[derive(Default)]
struct Pending {
    fire: Option<Instant>,
    answers: Vec<Record>,
    known: Vec<Record>,
    /// The source of a truncated query whose known answers continue in
    /// later packets (RFC 6762, 7.2).
    continuing: Option<SocketAddr>,
}

/// A Multicast DNS responder for one interface.
pub struct Responder {
    host: Name,
    addrs: Vec<Ipv6Addr>,
    host_phase: Phase,
    host_announced: bool,
    host_reprobing: bool,
    services: Vec<Service>,
    pending: Pending,
    last_multicast: HashMap<Vec<u8>, Instant>,
    out: VecDeque<Transmit>,
    events: VecDeque<ResponderEvent>,
    drbg: Drbg,
}

fn services_meta() -> Name {
    // A fixed valid name.
    Name::parse("_services._dns-sd._udp.local").expect("valid")
}

fn record_key(r: &Record) -> Vec<u8> {
    let mut k = r.name.canonical();
    k.extend_from_slice(&r.rtype().to_be_bytes());
    k.extend_from_slice(&r.data.canonical());
    k
}

/// Orders record sets for the probe tie-break of RFC 6762, 8.2.
fn probe_order(mut a: Vec<&Record>, mut b: Vec<&Record>) -> std::cmp::Ordering {
    let key = |r: &&Record| (r.class, r.rtype(), r.data.canonical());
    a.sort_by_key(key);
    b.sort_by_key(key);
    a.dedup_by(|x, y| x.same_as(y));
    b.dedup_by(|x, y| x.same_as(y));
    let ka: Vec<_> = a.iter().map(key).collect();
    let kb: Vec<_> = b.iter().map(key).collect();
    ka.cmp(&kb)
}

impl Responder {
    /// A responder owning `host`, such as `B75AFB458ECD.local`, with the
    /// IPv6 addresses of this interface on which Matter messages are
    /// accepted (CORE-4.3.2.6-001, CORE-4.3.3-006). Probing for the host
    /// name starts at once.
    pub fn new(host: Name, addrs: Vec<Ipv6Addr>, now: Instant, mut drbg: Drbg) -> Self {
        let first = now + Self::jitter(&mut drbg, 0, 250);
        Self {
            host,
            addrs,
            host_phase: Phase::Probing {
                sent: 0,
                next: first,
            },
            host_announced: false,
            host_reprobing: false,
            services: Vec::new(),
            pending: Pending::default(),
            last_multicast: HashMap::new(),
            out: VecDeque::new(),
            events: VecDeque::new(),
            drbg,
        }
    }

    fn jitter(drbg: &mut Drbg, min_ms: u64, max_ms: u64) -> Duration {
        let mut b = [0u8; 4];
        drbg.generate(&mut b, b"mdns jitter");
        let span = max_ms - min_ms + 1;
        Duration::from_millis(min_ms + u64::from(u32::from_le_bytes(b)) % span)
    }

    /// The host name.
    pub fn host(&self) -> &Name {
        &self.host
    }

    /// The addresses published for the host.
    pub fn addresses(&self) -> &[Ipv6Addr] {
        &self.addrs
    }

    /// Whether the host name and every service have been announced.
    pub fn is_ready(&self) -> bool {
        self.host_phase == Phase::Ready && self.services.iter().all(|s| s.phase == Phase::Ready)
    }

    /// Takes a new host name, as when the link-layer address rotates
    /// (4.3.1.1) or after a conflict. Every record that names the old host
    /// is withdrawn and the new name is probed.
    pub fn set_host(&mut self, host: Name, now: Instant) {
        if self.host_announced {
            let bye: Vec<Record> = self
                .host_records()
                .into_iter()
                .chain(
                    self.services
                        .iter()
                        .filter(|s| s.announced)
                        .map(|s| self.srv(s)),
                )
                .collect();
            self.goodbye(bye);
        }
        self.host = host;
        self.host_announced = false;
        self.host_reprobing = false;
        self.host_phase = Phase::Probing {
            sent: 0,
            next: now + Self::jitter(&mut self.drbg, 0, 250),
        };
        for s in &mut self.services {
            if s.phase.live() {
                s.phase = Phase::Announcing { sent: 0, next: now };
            }
        }
    }

    /// Replaces the published addresses. Removed addresses get goodbye
    /// records; the new set is announced.
    pub fn set_addresses(&mut self, addrs: Vec<Ipv6Addr>, now: Instant) {
        if addrs == self.addrs {
            return;
        }
        if self.host_announced {
            let gone: Vec<Record> = self
                .addrs
                .iter()
                .filter(|a| !addrs.contains(a))
                .map(|a| self.aaaa(*a))
                .collect();
            self.goodbye(gone);
        }
        self.addrs = addrs;
        if self.host_phase.live() {
            self.host_phase = Phase::Announcing { sent: 0, next: now };
        }
    }

    /// Publishes a service. Its instance name is probed, then announced.
    pub fn register(&mut self, spec: ServiceSpec, now: Instant) -> Result<(), RegisterError> {
        let service = Name::parse(&format!("{}.local", spec.service))?;
        let instance = service.prepend(spec.instance.as_bytes())?;
        if self.services.iter().any(|s| s.instance == instance) {
            return Err(RegisterError::Duplicate);
        }
        let commissioner = |s: &str| s.eq_ignore_ascii_case(COMMISSIONER_SERVICE);
        if self.services.iter().any(|s| {
            s.spec.port == spec.port
                && (commissioner(&s.spec.service) != commissioner(&spec.service))
        }) {
            return Err(RegisterError::CommissionerPort);
        }
        let subtypes = Self::subtype_names(&spec.subtypes, &service)?;
        // A name probed with others that have not sent a probe yet joins
        // their schedule, so one probe packet carries them all (RFC 6762,
        // 8.1).
        let joined = std::iter::once(self.host_phase)
            .chain(self.services.iter().map(|s| s.phase))
            .find_map(|p| match p {
                Phase::Probing { sent: 0, next } if next >= now => Some(next),
                _ => None,
            });
        let next = joined.unwrap_or_else(|| now + Self::jitter(&mut self.drbg, 0, 250));
        self.services.push(Service {
            spec,
            instance,
            service,
            subtypes,
            phase: Phase::Probing { sent: 0, next },
            announced: false,
            reprobing: false,
        });
        Ok(())
    }

    fn subtype_names(subtypes: &[String], service: &Name) -> Result<Vec<Name>, WireError> {
        subtypes
            .iter()
            .map(|t| crate::matter::subtype_name(t, service))
            .collect()
    }

    fn find(&self, service: &str, instance: &str) -> Result<usize, RegisterError> {
        let svc = Name::parse(&format!("{service}.local"))?;
        let inst = svc.prepend(instance.as_bytes())?;
        self.services
            .iter()
            .position(|s| s.instance == inst)
            .ok_or(RegisterError::Unknown)
    }

    /// Changes a published service's TXT strings and subtypes. Subtypes no
    /// longer listed get goodbye records (as CORE-4.3.2.5-001 asks of
    /// `_IC`); the new records are announced.
    pub fn update(
        &mut self,
        service: &str,
        instance: &str,
        subtypes: Vec<String>,
        txt: Vec<Vec<u8>>,
        now: Instant,
    ) -> Result<(), RegisterError> {
        let i = self.find(service, instance)?;
        let names = Self::subtype_names(&subtypes, &self.services[i].service)?;
        let s = &self.services[i];
        if s.announced {
            let gone: Vec<Record> = s
                .subtypes
                .iter()
                .filter(|n| !names.contains(n))
                .map(|n| Record::new(n.clone(), OTHER_RECORD_TTL, Rdata::Ptr(s.instance.clone())))
                .collect();
            self.goodbye(gone);
        }
        let s = &mut self.services[i];
        s.spec.subtypes = subtypes;
        s.spec.txt = txt;
        s.subtypes = names;
        if s.phase.live() {
            s.phase = Phase::Announcing { sent: 0, next: now };
        }
        Ok(())
    }

    /// Withdraws a service, sending goodbye records if it was announced.
    pub fn withdraw(&mut self, service: &str, instance: &str) -> Result<(), RegisterError> {
        let i = self.find(service, instance)?;
        let s = self.services.remove(i);
        if s.announced {
            let bye = self.service_records(&s);
            self.goodbye(bye);
        }
        Ok(())
    }

    /// Withdraws everything, as before shutting down (RFC 6762, 10.1).
    pub fn withdraw_all(&mut self) {
        let mut bye = Vec::new();
        for s in std::mem::take(&mut self.services) {
            if s.announced {
                bye.extend(self.service_records(&s));
            }
        }
        if self.host_announced {
            bye.extend(self.host_records());
            self.host_announced = false;
        }
        self.goodbye(bye);
    }

    /// The published services.
    pub fn services(&self) -> impl Iterator<Item = &ServiceSpec> {
        self.services.iter().map(|s| &s.spec)
    }

    fn aaaa(&self, a: Ipv6Addr) -> Record {
        Record::new(self.host.clone(), HOST_RECORD_TTL, Rdata::Aaaa(a)).unique()
    }

    fn host_nsec(&self) -> Record {
        Record::new(
            self.host.clone(),
            HOST_RECORD_TTL,
            Rdata::Nsec {
                next: self.host.clone(),
                types: if self.addrs.is_empty() {
                    vec![]
                } else {
                    vec![TYPE_AAAA]
                },
            },
        )
        .unique()
    }

    fn host_records(&self) -> Vec<Record> {
        self.addrs.iter().map(|a| self.aaaa(*a)).collect()
    }

    fn srv(&self, s: &Service) -> Record {
        Record::new(
            s.instance.clone(),
            HOST_RECORD_TTL,
            Rdata::Srv {
                priority: 0,
                weight: 0,
                port: s.spec.port,
                target: self.host.clone(),
            },
        )
        .unique()
    }

    fn txt(s: &Service) -> Record {
        Record::new(
            s.instance.clone(),
            OTHER_RECORD_TTL,
            Rdata::Txt(s.spec.txt.clone()),
        )
        .unique()
    }

    fn instance_nsec(s: &Service) -> Record {
        Record::new(
            s.instance.clone(),
            HOST_RECORD_TTL,
            Rdata::Nsec {
                next: s.instance.clone(),
                types: vec![TYPE_TXT, TYPE_SRV],
            },
        )
        .unique()
    }

    fn ptrs(s: &Service) -> Vec<Record> {
        std::iter::once(&s.service)
            .chain(&s.subtypes)
            .map(|n| Record::new(n.clone(), OTHER_RECORD_TTL, Rdata::Ptr(s.instance.clone())))
            .collect()
    }

    fn enumeration(s: &Service) -> Record {
        Record::new(
            services_meta(),
            OTHER_RECORD_TTL,
            Rdata::Ptr(s.service.clone()),
        )
    }

    /// The records a service publishes, apart from the host's.
    fn service_records(&self, s: &Service) -> Vec<Record> {
        let mut v = Self::ptrs(s);
        v.push(self.srv(s));
        v.push(Self::txt(s));
        v
    }

    /// Every record that may answer a question now.
    fn live_records(&self) -> Vec<Record> {
        let mut v = Vec::new();
        if self.host_phase.live() {
            v.extend(self.host_records());
            v.push(self.host_nsec());
        }
        for s in self.services.iter().filter(|s| s.phase.live()) {
            v.extend(self.service_records(s));
            v.push(Self::instance_nsec(s));
            let e = Self::enumeration(s);
            if !v.iter().any(|r| r.same_as(&e)) {
                v.push(e);
            }
        }
        v
    }

    /// The records a name of ours claims while probing.
    fn proposed(&self, name: &Name) -> Vec<Record> {
        if *name == self.host {
            return self.host_records();
        }
        self.services
            .iter()
            .filter(|s| s.instance == *name)
            .flat_map(|s| [self.srv(s), Self::txt(s)])
            .collect()
    }

    /// Our unique names, with whether each is live.
    fn unique_names(&self) -> Vec<(Name, Phase)> {
        let mut v = vec![(self.host.clone(), self.host_phase)];
        v.extend(self.services.iter().map(|s| (s.instance.clone(), s.phase)));
        v
    }

    fn goodbye(&mut self, records: Vec<Record>) {
        if records.is_empty() {
            return;
        }
        let mut m = Message::response();
        m.answers = records
            .into_iter()
            .map(|mut r| {
                r.ttl = 0;
                r
            })
            .collect();
        self.send(Destination::Multicast, m);
    }

    /// Encodes and queues `m`, splitting its answers over several packets
    /// and dropping additional records that do not fit.
    fn send(&mut self, to: Destination, m: Message) {
        let mut queue = vec![m];
        while let Some(mut m) = queue.pop() {
            if m.is_empty() {
                continue;
            }
            match m.encode() {
                Ok(d) if d.len() <= MAX_PACKET => self.out.push_back(Transmit { to, data: d }),
                _ if !m.additionals.is_empty() => {
                    m.additionals.pop();
                    queue.push(m);
                }
                _ if m.answers.len() > 1 => {
                    let rest = m.answers.split_off(m.answers.len() / 2);
                    let mut second = m.clone();
                    second.questions.clear();
                    second.answers = rest;
                    queue.push(second);
                    queue.push(m);
                }
                _ if m.authorities.len() > 1 => {
                    let rest = m.authorities.split_off(m.authorities.len() / 2);
                    let mut second = m.clone();
                    second.authorities = rest;
                    queue.push(second);
                    queue.push(m);
                }
                // One record too large for a packet: nothing to send.
                _ => {}
            }
        }
    }

    /// The additional records for a set of answers (RFC 6763, 12): for a
    /// PTR, the instance's SRV, TXT and NSEC; for an SRV, the host's AAAA
    /// records and NSEC. A TXT answer for one of our instances also brings
    /// the instance's SRV and the host's records: RFC 6763 recommends none
    /// there, but RFC 6762, 6 lets a responder add what the querier is
    /// likely to need, and a resolver that asks for TXT alone still needs
    /// the address to use the service (the development notes, S15 interop).
    fn additionals_for(&self, answers: &[Record], live: &[Record]) -> Vec<Record> {
        let mut want: Vec<Name> = Vec::new();
        let mut srv_of: Vec<Name> = Vec::new();
        let mut host = false;
        for a in answers {
            match &a.data {
                Rdata::Ptr(target) if a.name != services_meta() => {
                    want.push(target.clone());
                    host = true;
                }
                Rdata::Srv { .. } => host = true,
                Rdata::Txt(_)
                    if live
                        .iter()
                        .any(|r| r.name == a.name && r.rtype() == TYPE_SRV) =>
                {
                    srv_of.push(a.name.clone());
                    host = true;
                }
                _ => {}
            }
        }
        let mut out: Vec<Record> = live
            .iter()
            .filter(|r| {
                (want.contains(&r.name) && matches!(r.rtype(), TYPE_SRV | TYPE_TXT | TYPE_NSEC))
                    || (srv_of.contains(&r.name) && r.rtype() == TYPE_SRV)
                    || (host && r.name == self.host)
            })
            .cloned()
            .collect();
        out.retain(|r| !answers.iter().any(|a| a.same_as(r)));
        out
    }

    /// The datagram the responder wants to send next.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.out.pop_front()
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<ResponderEvent> {
        self.events.pop_front()
    }

    /// When [`handle_timeout`](Self::handle_timeout) is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        std::iter::once(self.host_phase.due())
            .chain(self.services.iter().map(|s| s.phase.due()))
            .chain(std::iter::once(self.pending.fire))
            .flatten()
            .min()
    }

    /// Runs the timers due by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.run_probes(now);
        self.run_announcements(now);
        if self.pending.fire.is_some_and(|t| t <= now) {
            self.fire_pending(now);
        }
    }

    fn run_probes(&mut self, now: Instant) {
        // A name whose last probe went 250 ms ago without a conflict is
        // claimed: it is announced now (RFC 6762, 8.1, 8.3).
        let claimed = |p: &mut Phase| {
            if let Phase::Probing { sent, next } = *p
                && next <= now
                && sent >= PROBE_COUNT
            {
                *p = Phase::Announcing { sent: 0, next: now };
            }
        };
        claimed(&mut self.host_phase);
        for s in &mut self.services {
            claimed(&mut s.phase);
        }
        let mut names = Vec::new();
        let due = |p: Phase| matches!(p, Phase::Probing { next, .. } if next <= now);
        if due(self.host_phase) {
            names.push(self.host.clone());
        }
        names.extend(
            self.services
                .iter()
                .filter(|s| due(s.phase))
                .map(|s| s.instance.clone()),
        );
        if names.is_empty() {
            return;
        }
        let mut m = Message::query();
        for n in &names {
            let mut q = Question::new(n.clone(), TYPE_ANY);
            // Probes ask for unicast responses (RFC 6762, 8.1).
            q.unicast_response = true;
            m.questions.push(q);
            m.authorities.extend(self.proposed(n));
        }
        self.send(Destination::Multicast, m);
        let advance = |p: &mut Phase| {
            if let Phase::Probing { sent, next } = *p
                && next <= now
            {
                *p = Phase::Probing {
                    sent: sent + 1,
                    next: now + PROBE_INTERVAL,
                };
            }
        };
        advance(&mut self.host_phase);
        for s in &mut self.services {
            advance(&mut s.phase);
        }
    }

    fn run_announcements(&mut self, now: Instant) {
        let due = |p: Phase| matches!(p, Phase::Announcing { next, .. } if next <= now);
        let host_due = due(self.host_phase);
        let svc_due: Vec<usize> = (0..self.services.len())
            .filter(|&i| due(self.services[i].phase))
            .collect();
        if !host_due && svc_due.is_empty() {
            return;
        }
        let mut m = Message::response();
        if host_due {
            m.answers.extend(self.host_records());
            m.additionals.push(self.host_nsec());
        }
        for &i in &svc_due {
            let s = &self.services[i];
            m.answers.extend(self.service_records(s));
            m.additionals.push(Self::instance_nsec(s));
            if self.host_phase.live() && !host_due {
                m.additionals.extend(self.host_records());
            }
        }
        for r in m.answers.iter().chain(&m.additionals) {
            self.last_multicast.insert(record_key(r), now);
        }
        self.send(Destination::Multicast, m);
        let step = |p: &mut Phase, name: &Name, events: &mut VecDeque<ResponderEvent>| {
            if let Phase::Announcing { sent, .. } = *p {
                let sent = sent + 1;
                if sent == 1 {
                    events.push_back(ResponderEvent::Announced(name.clone()));
                }
                *p = if sent >= ANNOUNCE_COUNT {
                    Phase::Ready
                } else {
                    Phase::Announcing {
                        sent,
                        next: now + ANNOUNCE_INTERVAL,
                    }
                };
            }
        };
        if host_due {
            let host = self.host.clone();
            step(&mut self.host_phase, &host, &mut self.events);
            self.host_announced = true;
            self.host_reprobing = false;
        }
        for i in svc_due {
            let s = &mut self.services[i];
            let name = s.instance.clone();
            step(&mut s.phase, &name, &mut self.events);
            s.announced = true;
            s.reprobing = false;
        }
    }

    /// Handles one received datagram from `from`.
    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant) {
        let Ok(m) = Message::decode(data) else {
            return;
        };
        // Messages with a non-zero opcode or response code are ignored
        // (RFC 6762, 18.3, 18.11).
        if m.opcode != 0 || m.rcode != 0 {
            return;
        }
        if m.response {
            // Responses from a source port other than 5353 are not
            // Multicast DNS (RFC 6762, 6).
            if from.port() == MDNS_PORT {
                self.check_conflicts(&m, now);
            }
        } else {
            self.on_query(&m, from, now);
        }
    }

    /// RFC 6762, 8.1 and 9: a response holding a record with one of our
    /// unique names, of a type we publish for it, with data we do not
    /// publish, is a conflict.
    fn check_conflicts(&mut self, m: &Message, now: Instant) {
        for (name, phase) in self.unique_names() {
            let ours = match phase {
                Phase::Probing { .. } => self.proposed(&name),
                Phase::Announcing { .. } | Phase::Ready => self
                    .live_records()
                    .into_iter()
                    .filter(|r| r.name == name)
                    .collect(),
                Phase::Conflicted => continue,
            };
            let clash = m.answers.iter().chain(&m.additionals).any(|r| {
                r.name == name
                    && r.ttl > 0
                    && ours.iter().any(|o| o.same_set(r))
                    && !ours.iter().any(|o| o.same_as(r))
            });
            if clash {
                self.conflict(&name, now);
            }
        }
    }

    fn conflict(&mut self, name: &Name, now: Instant) {
        let next = now + Self::jitter(&mut self.drbg, 0, 250);
        if *name == self.host {
            match self.host_phase {
                Phase::Probing { .. } => {
                    self.host_phase = Phase::Conflicted;
                    self.events
                        .push_back(ResponderEvent::Conflict(name.clone()));
                }
                Phase::Announcing { .. } | Phase::Ready if !self.host_reprobing => {
                    // Probe again before giving the name up (RFC 6762, 9).
                    self.host_reprobing = true;
                    self.host_phase = Phase::Probing { sent: 0, next };
                }
                Phase::Announcing { .. } | Phase::Ready => {
                    self.host_phase = Phase::Conflicted;
                    self.events
                        .push_back(ResponderEvent::Conflict(name.clone()));
                }
                Phase::Conflicted => {}
            }
            return;
        }
        let Some(i) = self.services.iter().position(|s| s.instance == *name) else {
            return;
        };
        let s = &mut self.services[i];
        if s.phase.live() && !s.reprobing {
            s.reprobing = true;
            s.phase = Phase::Probing { sent: 0, next };
            return;
        }
        // The other host keeps the name: drop the service without
        // goodbyes, since the records are now the other host's.
        self.services.remove(i);
        self.events
            .push_back(ResponderEvent::Conflict(name.clone()));
    }

    fn on_query(&mut self, m: &Message, from: SocketAddr, now: Instant) {
        let legacy = from.port() != MDNS_PORT;
        // Known answers continuing a truncated query (RFC 6762, 7.2).
        if m.questions.is_empty() {
            if self.pending.continuing == Some(from) {
                self.pending.known.extend(m.answers.iter().cloned());
                if !m.truncated {
                    self.pending.continuing = None;
                }
            }
            return;
        }
        if !m.authorities.is_empty() && !legacy {
            self.on_probe(m, now);
        }
        let live = self.live_records();
        let mut multicast = Vec::new();
        let mut unicast = Vec::new();
        let mut negative = Vec::new();
        for q in &m.questions {
            let answers: Vec<Record> = live
                .iter()
                .filter(|r| q.matches(r) && r.rtype() != TYPE_NSEC)
                .cloned()
                .collect();
            if answers.is_empty() {
                // A name of ours without the type asked for: say so with
                // its NSEC record (RFC 6762, 6.1).
                if let Some(n) = live
                    .iter()
                    .find(|r| r.name == q.name && r.rtype() == TYPE_NSEC)
                {
                    negative.push(n.clone());
                }
                continue;
            }
            if legacy || q.unicast_response {
                unicast.extend(answers);
            } else {
                multicast.extend(answers);
            }
        }
        let suppressed = |r: &Record| m.answers.iter().any(|k| k.same_as(r) && k.ttl >= r.ttl / 2);
        if legacy {
            // Legacy unicast: echo the ID and question, cap TTLs and clear
            // cache-flush bits (RFC 6762, 6.7).
            let mut answers = unicast;
            dedup(&mut answers);
            let mut additionals = self.additionals_for(&answers, &live);
            additionals.extend(negative);
            dedup(&mut additionals);
            if answers.is_empty() && additionals.is_empty() {
                return;
            }
            let fix = |mut r: Record| {
                r.ttl = r.ttl.min(LEGACY_TTL);
                r.cache_flush = false;
                r
            };
            let mut resp = Message::response();
            resp.id = m.id;
            resp.questions = m.questions.clone();
            resp.answers = answers.into_iter().map(fix).collect();
            resp.additionals = additionals.into_iter().map(fix).collect();
            self.send(Destination::Unicast(from), resp);
            return;
        }
        unicast.retain(|r| !suppressed(r));
        dedup(&mut unicast);
        if !unicast.is_empty() {
            let mut resp = Message::response();
            resp.additionals = self.additionals_for(&unicast, &live);
            resp.answers = unicast;
            self.send(Destination::Unicast(from), resp);
        }
        if multicast.is_empty() {
            if !negative.is_empty() {
                let mut resp = Message::response();
                dedup(&mut negative);
                resp.additionals = negative;
                self.send(Destination::Multicast, resp);
            }
            return;
        }
        // Answers made only of unique records go at once; others wait
        // 20 to 120 ms, or 400 to 500 ms after a truncated query, so
        // responses aggregate (RFC 6762, 6).
        let all_unique = multicast.iter().all(|r| r.cache_flush);
        let delay = if m.truncated {
            Self::jitter(&mut self.drbg, 400, 500)
        } else if all_unique {
            Duration::ZERO
        } else {
            Self::jitter(&mut self.drbg, 20, 120)
        };
        let fire = now + delay;
        self.pending.fire = Some(self.pending.fire.map_or(fire, |f| f.min(fire)));
        self.pending.answers.extend(multicast);
        self.pending.answers.extend(negative);
        self.pending.known.extend(m.answers.iter().cloned());
        if m.truncated {
            self.pending.continuing = Some(from);
        }
        if delay.is_zero() {
            self.fire_pending(now);
        }
    }

    fn fire_pending(&mut self, now: Instant) {
        let p = std::mem::take(&mut self.pending);
        let live = self.live_records();
        let mut answers: Vec<Record> = p
            .answers
            .into_iter()
            // Records withdrawn since the query are not sent.
            .filter(|r| live.iter().any(|l| l.same_as(r)))
            .filter(|r| !p.known.iter().any(|k| k.same_as(r) && k.ttl >= r.ttl / 2))
            .filter(|r| {
                self.last_multicast
                    .get(&record_key(r))
                    .is_none_or(|t| now.duration_since(*t) >= RATE_LIMIT)
            })
            .collect();
        dedup(&mut answers);
        let (nsec, answers): (Vec<Record>, Vec<Record>) =
            answers.into_iter().partition(|r| r.rtype() == TYPE_NSEC);
        let mut additionals = self.additionals_for(&answers, &live);
        additionals.extend(nsec);
        dedup(&mut additionals);
        additionals.retain(|r| !p.known.iter().any(|k| k.same_as(r) && k.ttl >= r.ttl / 2));
        if answers.is_empty() && additionals.is_empty() {
            return;
        }
        for r in answers.iter().chain(&additionals) {
            self.last_multicast.insert(record_key(r), now);
        }
        let mut resp = Message::response();
        resp.answers = answers;
        resp.additionals = additionals;
        self.send(Destination::Multicast, resp);
    }

    /// A probe for one of our names: defend a live name at once (RFC
    /// 6762, 8.1); for a name we are probing, the tie-break of 8.2
    /// decides who goes on.
    fn on_probe(&mut self, m: &Message, now: Instant) {
        for (name, phase) in self.unique_names() {
            if !m.questions.iter().any(|q| q.name == name) {
                continue;
            }
            let theirs: Vec<&Record> = m.authorities.iter().filter(|r| r.name == name).collect();
            match phase {
                Phase::Probing { .. } => {
                    let ours = self.proposed(&name);
                    if probe_order(ours.iter().collect(), theirs) == std::cmp::Ordering::Less {
                        // We lose: wait a second and probe again.
                        let next = now + PROBE_DEFER;
                        if name == self.host {
                            self.host_phase = Phase::Probing { sent: 0, next };
                        } else if let Some(s) =
                            self.services.iter_mut().find(|s| s.instance == name)
                        {
                            s.phase = Phase::Probing { sent: 0, next };
                        }
                    }
                }
                Phase::Announcing { .. } | Phase::Ready => {
                    let ours: Vec<Record> = self
                        .live_records()
                        .into_iter()
                        .filter(|r| r.name == name && r.rtype() != TYPE_NSEC)
                        .collect();
                    // Our own probe, looped back, is not a challenge.
                    if probe_order(ours.iter().collect(), theirs) == std::cmp::Ordering::Equal {
                        continue;
                    }
                    let fresh: Vec<Record> = ours
                        .into_iter()
                        .filter(|r| {
                            self.last_multicast
                                .get(&record_key(r))
                                .is_none_or(|t| now.duration_since(*t) >= PROBE_DEFENCE_LIMIT)
                        })
                        .collect();
                    if fresh.is_empty() {
                        continue;
                    }
                    for r in &fresh {
                        self.last_multicast.insert(record_key(r), now);
                    }
                    let mut resp = Message::response();
                    resp.answers = fresh;
                    self.send(Destination::Multicast, resp);
                }
                Phase::Conflicted => {}
            }
        }
    }
}

fn dedup(v: &mut Vec<Record>) {
    let mut out: Vec<Record> = Vec::with_capacity(v.len());
    for r in v.drain(..) {
        if !out.iter().any(|o| o.same_as(&r)) {
            out.push(r);
        }
    }
    *v = out;
}
