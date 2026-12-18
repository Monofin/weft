//! A Multicast DNS querier (RFC 6762) that browses for and resolves
//! DNS-SD services (RFC 6763) on one interface.
//!
//! Like [`Responder`](crate::Responder), [`Querier`] does no I/O. Its
//! timers are those of RFC 6762: continuous querying with intervals that
//! start at one second and double up to an hour (5.2), cache refresh
//! queries at 80, 85, 90 and 95 percent of a record's TTL (5.2), and the
//! one-second grace before a goodbye or flushed record goes (10.1, 10.2).
//!
//! Only AAAA records give addresses: A records are ignored, as Matter does
//! not use IPv4 (CORE-4.3-001, CORE-4.3-003, CORE-2.5.6.4-001).

use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;

use crate::responder::{Destination, MAX_PACKET, MDNS_PORT, Transmit};
use crate::wire::{
    Message, Name, Question, Rdata, Record, TYPE_A, TYPE_AAAA, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};

const FIRST_INTERVAL: Duration = Duration::from_secs(1);
const MAX_INTERVAL: Duration = Duration::from_secs(3600);
const FLUSH_GRACE: Duration = Duration::from_secs(1);
/// Records cached at most; past this, those closest to expiry go first.
pub const MAX_CACHE: usize = 1024;

/// A query handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QueryId(u64);

/// A resolved service instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedService {
    /// The instance name, such as
    /// `87E1B004E235A130-8FC7772401CD0696._matter._tcp.local`.
    pub instance: Name,
    /// The target host.
    pub host: Name,
    /// The port.
    pub port: u16,
    /// The TXT strings: empty when no TXT record is known.
    pub txt: Vec<Vec<u8>>,
    /// The host's IPv6 addresses, each with this interface as its scope.
    pub addresses: Vec<SocketAddrV6>,
}

impl ResolvedService {
    /// The first label of the instance name, as text.
    pub fn instance_label(&self) -> String {
        String::from_utf8_lossy(self.instance.first().unwrap_or_default()).into_owned()
    }
}

/// What the querier reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuerierEvent {
    /// A browse found an instance.
    Added {
        /// The browse.
        query: QueryId,
        /// The instance.
        instance: Name,
    },
    /// An instance went away from a browse.
    Removed {
        /// The browse.
        query: QueryId,
        /// The instance.
        instance: Name,
    },
    /// A resolve has a result, or its result changed.
    Resolved {
        /// The resolve.
        query: QueryId,
        /// The result.
        service: ResolvedService,
    },
    /// A resolved instance's SRV record or every address went away.
    Unresolved {
        /// The resolve.
        query: QueryId,
        /// The instance.
        instance: Name,
    },
}

#[derive(Debug, Clone)]
enum Kind {
    /// PTR records of a service type or subtype.
    Browse(Name),
    /// SRV, TXT and then AAAA records of one instance.
    Resolve(Name),
}

#[derive(Debug)]
struct Active {
    id: QueryId,
    kind: Kind,
    next: Instant,
    interval: Duration,
    browse: Vec<Name>,
    resolved: Option<ResolvedService>,
}

#[derive(Debug, Clone)]
struct Cached {
    record: Record,
    received: Instant,
    expires: Instant,
    /// Refresh queries sent for this record: 0 to 4.
    refreshes: u8,
}

impl Cached {
    fn refresh_at(&self) -> Option<Instant> {
        let pct = match self.refreshes {
            0 => 80,
            1 => 85,
            2 => 90,
            3 => 95,
            _ => return None,
        };
        let ttl = self.expires.duration_since(self.received);
        Some(self.received + ttl * pct / 100)
    }
}

/// A Multicast DNS querier for one interface.
pub struct Querier {
    scope_id: u32,
    cache: Vec<Cached>,
    queries: Vec<Active>,
    next_id: u64,
    out: VecDeque<Transmit>,
    events: VecDeque<QuerierEvent>,
    drbg: Drbg,
}

impl Querier {
    /// A querier on the interface with index `scope_id`.
    pub fn new(scope_id: u32, drbg: Drbg) -> Self {
        Self {
            scope_id,
            cache: Vec::new(),
            queries: Vec::new(),
            next_id: 1,
            out: VecDeque::new(),
            events: VecDeque::new(),
            drbg,
        }
    }

    fn jitter(&mut self, min_ms: u64, max_ms: u64) -> Duration {
        let mut b = [0u8; 4];
        self.drbg.generate(&mut b, b"mdns jitter");
        Duration::from_millis(min_ms + u64::from(u32::from_le_bytes(b)) % (max_ms - min_ms + 1))
    }

    fn start(&mut self, kind: Kind, now: Instant) -> QueryId {
        let id = QueryId(self.next_id);
        self.next_id += 1;
        // The first query waits 20 to 120 ms (RFC 6762, 5.2).
        let next = now + self.jitter(20, 120);
        self.queries.push(Active {
            id,
            kind,
            next,
            interval: FIRST_INTERVAL,
            browse: Vec::new(),
            resolved: None,
        });
        // Cached answers count at once.
        self.update(now);
        id
    }

    /// Browses for instances of a service type or subtype, such as
    /// `_matterc._udp.local` or `_L840._sub._matterc._udp.local`.
    pub fn browse(&mut self, service: Name, now: Instant) -> QueryId {
        self.start(Kind::Browse(service), now)
    }

    /// Resolves one instance: its SRV and TXT records, then its host's
    /// addresses. Matter resolves an operational peer this way rather than
    /// by browsing (CORE-4.3.2.8-007).
    pub fn resolve(&mut self, instance: Name, now: Instant) -> QueryId {
        self.start(Kind::Resolve(instance), now)
    }

    /// Stops a query.
    pub fn stop(&mut self, id: QueryId) {
        self.queries.retain(|q| q.id != id);
    }

    /// The datagram the querier wants to send next.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.out.pop_front()
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<QuerierEvent> {
        self.events.pop_front()
    }

    /// When [`handle_timeout`](Self::handle_timeout) is next due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let q = self.queries.iter().map(|q| q.next);
        let c = self.cache.iter().flat_map(|c| {
            let refresh = self.wanted(&c.record).then(|| c.refresh_at()).flatten();
            [Some(c.expires), refresh]
        });
        q.chain(c.flatten()).min()
    }

    /// The questions the active queries ask now.
    fn questions(&self, q: &Active) -> Vec<Question> {
        match &q.kind {
            Kind::Browse(n) => vec![Question::new(n.clone(), TYPE_PTR)],
            Kind::Resolve(n) => {
                let mut v = vec![
                    Question::new(n.clone(), TYPE_SRV),
                    Question::new(n.clone(), TYPE_TXT),
                ];
                for host in self.srv_targets(n) {
                    v.push(Question::new(host, TYPE_AAAA));
                }
                v
            }
        }
    }

    fn srv_targets(&self, instance: &Name) -> Vec<Name> {
        let mut v: Vec<Name> = Vec::new();
        for c in &self.cache {
            if let Rdata::Srv { target, .. } = &c.record.data
                && c.record.name == *instance
                && !v.contains(target)
            {
                v.push(target.clone());
            }
        }
        v
    }

    /// Whether some active query wants this record kept fresh.
    fn wanted(&self, r: &Record) -> bool {
        self.queries.iter().any(|q| {
            self.questions(q)
                .iter()
                .any(|qq| qq.name == r.name && qq.qtype == r.rtype())
        })
    }

    /// Runs the timers due by `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        // Expired records go.
        let before = self.cache.len();
        self.cache.retain(|c| c.expires > now);
        let expired = self.cache.len() != before;
        // Questions due: continuous queries and cache refreshes.
        let mut questions: Vec<Question> = Vec::new();
        let due: Vec<usize> = (0..self.queries.len())
            .filter(|&i| self.queries[i].next <= now)
            .collect();
        for i in due {
            questions.extend(self.questions(&self.queries[i]));
            let q = &mut self.queries[i];
            q.next = now + q.interval;
            q.interval = (q.interval * 2).min(MAX_INTERVAL);
        }
        let mut refresh = Vec::new();
        for (i, c) in self.cache.iter().enumerate() {
            if c.refresh_at().is_some_and(|t| t <= now) {
                refresh.push(i);
            }
        }
        for i in refresh {
            let wanted = self.wanted(&self.cache[i].record);
            let c = &mut self.cache[i];
            c.refreshes += 1;
            if wanted {
                questions.push(Question::new(c.record.name.clone(), c.record.rtype()));
            }
        }
        if !questions.is_empty() {
            self.send_query(questions, now);
        }
        if expired {
            self.update(now);
        }
    }

    /// Sends the questions with known answers: cached records that answer
    /// them with more than half their TTL left (RFC 6762, 7.1).
    fn send_query(&mut self, mut questions: Vec<Question>, now: Instant) {
        questions.dedup();
        let mut known: Vec<Record> = Vec::new();
        for c in &self.cache {
            let left = c.expires.saturating_duration_since(now);
            let ttl = c.expires.duration_since(c.received);
            if left * 2 > ttl && questions.iter().any(|q| q.matches(&c.record)) {
                let mut r = c.record.clone();
                r.ttl = u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
                known.push(r);
            }
        }
        let mut m = Message::query();
        m.questions = questions;
        // Known answers past one packet's room go in following packets,
        // with the truncation bit set on all but the last (RFC 6762, 7.2).
        let mut rest = known;
        loop {
            let mut taken = 0;
            while taken < rest.len() {
                m.answers.push(rest[taken].clone());
                if m.encode().map_or(true, |d| d.len() > MAX_PACKET) {
                    m.answers.pop();
                    break;
                }
                taken += 1;
            }
            if taken == 0 && !rest.is_empty() {
                // A known answer too large for any packet: leave it out.
                rest.remove(0);
                continue;
            }
            rest.drain(..taken);
            m.truncated = !rest.is_empty();
            if let Ok(d) = m.encode() {
                self.out.push_back(Transmit {
                    to: Destination::Multicast,
                    data: d,
                });
            }
            if rest.is_empty() {
                break;
            }
            m = Message::query();
        }
    }

    /// Handles one received datagram from `from`.
    pub fn receive(&mut self, data: &[u8], from: SocketAddr, now: Instant) {
        // Only responses from port 5353 are Multicast DNS (RFC 6762, 6).
        if from.port() != MDNS_PORT {
            return;
        }
        let Ok(m) = Message::decode(data) else {
            return;
        };
        if !m.response || m.opcode != 0 || m.rcode != 0 {
            return;
        }
        let records: Vec<&Record> = m
            .answers
            .iter()
            .chain(&m.additionals)
            .filter(|r| r.rtype() != TYPE_A)
            .collect();
        // A cache-flush record replaces, a second later, every record of
        // its set received more than a second ago (RFC 6762, 10.2).
        for r in records.iter().filter(|r| r.cache_flush) {
            for c in &mut self.cache {
                if c.record.same_set(r)
                    && now.duration_since(c.received) > FLUSH_GRACE
                    && !records.iter().any(|x| x.same_as(&c.record))
                {
                    c.expires = c.expires.min(now + FLUSH_GRACE);
                }
            }
        }
        for r in records {
            let existing = self.cache.iter_mut().find(|c| c.record.same_as(r));
            if r.ttl == 0 {
                // A goodbye: keep it for one second (RFC 6762, 10.1).
                if let Some(c) = existing {
                    c.received = now;
                    c.expires = now + FLUSH_GRACE;
                    c.refreshes = 4;
                }
                continue;
            }
            let expires = now + Duration::from_secs(r.ttl.into());
            match existing {
                Some(c) => {
                    c.record = r.clone();
                    c.received = now;
                    c.expires = expires;
                    c.refreshes = 0;
                }
                None => self.cache.push(Cached {
                    record: r.clone(),
                    received: now,
                    expires,
                    refreshes: 0,
                }),
            }
        }
        if self.cache.len() > MAX_CACHE {
            self.cache.sort_by_key(|c| std::cmp::Reverse(c.expires));
            self.cache.truncate(MAX_CACHE);
        }
        self.update(now);
    }

    fn live(&self, now: Instant) -> impl Iterator<Item = &Record> {
        // A record in its one-second goodbye or flush grace is gone for
        // the purpose of results.
        self.cache
            .iter()
            .filter(move |c| c.expires > now && (c.refreshes < 4 || c.expires > now + FLUSH_GRACE))
            .map(|c| &c.record)
    }

    fn resolve_now(&self, instance: &Name, now: Instant) -> Option<ResolvedService> {
        let (host, port) = self.live(now).find_map(|r| match &r.data {
            Rdata::Srv { port, target, .. } if r.name == *instance => Some((target.clone(), *port)),
            _ => None,
        })?;
        let txt = self
            .live(now)
            .find_map(|r| match &r.data {
                Rdata::Txt(t) if r.name == *instance => Some(t.clone()),
                _ => None,
            })
            .unwrap_or_default();
        let mut addrs: Vec<Ipv6Addr> = self
            .live(now)
            .filter_map(|r| match r.data {
                Rdata::Aaaa(a) if r.name == host => Some(a),
                _ => None,
            })
            .collect();
        addrs.sort();
        addrs.dedup();
        if addrs.is_empty() {
            return None;
        }
        let scope = self.scope_id;
        Some(ResolvedService {
            instance: instance.clone(),
            host,
            port,
            txt,
            addresses: addrs
                .into_iter()
                .map(|a| SocketAddrV6::new(a, port, 0, scope))
                .collect(),
        })
    }

    /// Compares every query's results with what it last reported.
    fn update(&mut self, now: Instant) {
        let mut events = Vec::new();
        let mut results: BTreeMap<QueryId, (Vec<Name>, Option<ResolvedService>)> = BTreeMap::new();
        for q in &self.queries {
            match &q.kind {
                Kind::Browse(svc) => {
                    let mut found: Vec<Name> = Vec::new();
                    for r in self.live(now) {
                        if let Rdata::Ptr(inst) = &r.data
                            && r.name == *svc
                            && !found.contains(inst)
                        {
                            found.push(inst.clone());
                        }
                    }
                    for n in &found {
                        if !q.browse.contains(n) {
                            events.push(QuerierEvent::Added {
                                query: q.id,
                                instance: n.clone(),
                            });
                        }
                    }
                    for n in &q.browse {
                        if !found.contains(n) {
                            events.push(QuerierEvent::Removed {
                                query: q.id,
                                instance: n.clone(),
                            });
                        }
                    }
                    results.insert(q.id, (found, None));
                }
                Kind::Resolve(inst) => {
                    let r = self.resolve_now(inst, now);
                    match (&q.resolved, &r) {
                        (old, Some(new)) if old.as_ref() != Some(new) => {
                            events.push(QuerierEvent::Resolved {
                                query: q.id,
                                service: new.clone(),
                            })
                        }
                        (Some(_), None) => events.push(QuerierEvent::Unresolved {
                            query: q.id,
                            instance: inst.clone(),
                        }),
                        _ => {}
                    }
                    results.insert(q.id, (Vec::new(), r));
                }
            }
        }
        for q in &mut self.queries {
            if let Some((b, r)) = results.remove(&q.id) {
                q.browse = b;
                q.resolved = r;
            }
        }
        self.events.extend(events);
    }

    /// Asks now for a resolve's records, as when the peer's last-known
    /// address stops answering (CORE-4.3.2.8-003), restarting its interval.
    pub fn requery(&mut self, id: QueryId, now: Instant) {
        if let Some(q) = self.queries.iter_mut().find(|q| q.id == id) {
            q.next = now;
            q.interval = FIRST_INTERVAL;
        }
        self.handle_timeout(now);
    }
}
