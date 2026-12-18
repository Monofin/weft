//! The responder and querier on a simulated link.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;
use weft_dnssd::matter::*;
use weft_dnssd::responder::{MDNS_PORT, RegisterError};
use weft_dnssd::wire::*;
use weft_dnssd::*;

const SCOPE: u32 = 7;

fn addr(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
}

fn sock(last: u16, port: u16) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(addr(last), port, 0, SCOPE))
}

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

/// A link with responders and queriers, each at its own address. Every
/// multicast reaches every member, the sender included, as with
/// multicast loopback.
struct Link {
    now: Instant,
    responders: Vec<(u16, Responder)>,
    queriers: Vec<(u16, Querier)>,
    /// Every datagram sent: time, sender, destination and message.
    log: Vec<(Instant, u16, Destination, Message)>,
    q_events: Vec<QuerierEvent>,
    r_events: Vec<(u16, ResponderEvent)>,
}

impl Link {
    fn new() -> Self {
        Self {
            now: Instant::now(),
            responders: Vec::new(),
            queriers: Vec::new(),
            log: Vec::new(),
            q_events: Vec::new(),
            r_events: Vec::new(),
        }
    }

    fn responder(&mut self, at: u16, host: &str, addrs: Vec<Ipv6Addr>) -> usize {
        let r = Responder::new(n(host), addrs, self.now, Drbg::new(&at.to_le_bytes()));
        self.responders.push((at, r));
        self.responders.len() - 1
    }

    fn querier(&mut self, at: u16) -> usize {
        let q = Querier::new(SCOPE, Drbg::new(&[at as u8, 0x51]));
        self.queriers.push((at, q));
        self.queriers.len() - 1
    }

    fn r(&mut self, i: usize) -> &mut Responder {
        &mut self.responders[i].1
    }

    fn q(&mut self, i: usize) -> &mut Querier {
        &mut self.queriers[i].1
    }

    /// Delivers a datagram from `from` (address, port) to the link.
    fn deliver(&mut self, from: u16, port: u16, to: Destination, data: &[u8]) {
        let src = sock(from, port);
        let now = self.now;
        let reaches = |at: u16| match to {
            Destination::Multicast => true,
            Destination::Unicast(a) => a.ip() == std::net::IpAddr::V6(addr(at)),
        };
        for (at, r) in &mut self.responders {
            if reaches(*at) {
                r.receive(data, src, now);
            }
        }
        for (at, q) in &mut self.queriers {
            if reaches(*at) {
                q.receive(data, src, now);
            }
        }
    }

    /// Moves every queued datagram until none is left.
    fn settle(&mut self) {
        loop {
            let mut sent = Vec::new();
            for (at, r) in &mut self.responders {
                while let Some(t) = r.poll_transmit() {
                    sent.push((*at, t));
                }
                while let Some(e) = r.poll_event() {
                    self.r_events.push((*at, e));
                }
            }
            for (at, q) in &mut self.queriers {
                while let Some(t) = q.poll_transmit() {
                    sent.push((*at, t));
                }
                while let Some(e) = q.poll_event() {
                    self.q_events.push(e);
                }
            }
            if sent.is_empty() {
                return;
            }
            for (at, t) in sent {
                let m = Message::decode(&t.data).unwrap();
                assert!(t.data.len() <= weft_dnssd::responder::MAX_PACKET);
                self.log.push((self.now, at, t.to, m));
                self.deliver(at, MDNS_PORT, t.to, &t.data);
            }
        }
    }

    /// Runs every timer until `d` has passed.
    fn run(&mut self, d: Duration) {
        let end = self.now + d;
        self.settle();
        loop {
            let next = self
                .responders
                .iter()
                .filter_map(|(_, r)| r.poll_timeout())
                .chain(self.queriers.iter().filter_map(|(_, q)| q.poll_timeout()))
                .min();
            match next {
                Some(t) if t <= end => {
                    self.now = self.now.max(t);
                    let now = self.now;
                    for (_, r) in &mut self.responders {
                        r.handle_timeout(now);
                    }
                    for (_, q) in &mut self.queriers {
                        q.handle_timeout(now);
                    }
                    self.settle();
                }
                _ => break,
            }
        }
        self.now = end;
    }

    fn sent_by(&self, at: u16) -> Vec<&(Instant, u16, Destination, Message)> {
        self.log.iter().filter(|l| l.1 == at).collect()
    }
}

fn commissionable(instance: &str, port: u16, mode: CommissioningMode) -> ServiceSpec {
    let txt = CommissionableTxt {
        discriminator: Some(840),
        vendor_product: Some(VendorProduct {
            vendor_id: 0xfff1,
            product_id: Some(0x8000),
        }),
        mode,
        ..Default::default()
    };
    ServiceSpec {
        instance: instance.into(),
        service: COMMISSIONABLE_SERVICE.into(),
        subtypes: txt.subtypes(),
        port,
        txt: txt.to_txt().unwrap(),
    }
}

const HOST: &str = "B75AFB458ECD.local";
const INSTANCE: &str = "DD200C20D25AE5F7";

fn instance() -> Name {
    n("DD200C20D25AE5F7._matterc._udp.local")
}

/// A link with one published commissionable service at fe80::a, ready.
fn published() -> (Link, usize) {
    let mut l = Link::new();
    let r = l.responder(0xa, HOST, vec![addr(0xa), "fd00::a".parse().unwrap()]);
    let now = l.now;
    l.r(r)
        .register(
            commissionable(INSTANCE, 5540, CommissioningMode::Basic),
            now,
        )
        .unwrap();
    l.run(Duration::from_secs(3));
    assert!(l.r(r).is_ready());
    (l, r)
}

/// RFC 6762, 8.1 and 8.3: three probes 250 ms apart asking for unicast
/// replies with the proposed records, then two announcements a second
/// apart. The host has AAAA records for every address
/// (CORE-4.3.1.4-001) and no A record (CORE-4.3-002), and says so in
/// NSEC (RFC 6762, 6.1).
// req: CORE-4.3.1.4-001, CORE-4.3-002, CORE-4.3-004, CORE-4.3.2.6-001, CORE-4.3.3-006, CORE-5.4.2.3.3-040, CORE-4.3.1-008, CORE-4.3.1-004
#[test]
fn probes_then_announces() {
    let (l, _) = published();
    let sent = l.sent_by(0xa);
    let probes: Vec<_> = sent.iter().filter(|s| !s.3.response).collect();
    assert_eq!(probes.len(), 3);
    for w in probes.windows(2) {
        assert_eq!(w[1].0 - w[0].0, Duration::from_millis(250));
    }
    for p in &probes {
        assert!(
            p.3.questions
                .iter()
                .all(|q| q.unicast_response && q.qtype == TYPE_ANY)
        );
        assert!(p.3.questions.iter().any(|q| q.name == n(HOST)));
        assert!(p.3.questions.iter().any(|q| q.name == instance()));
        assert_eq!(
            p.3.authorities
                .iter()
                .filter(|r| r.rtype() == TYPE_AAAA)
                .count(),
            2
        );
        assert!(p.3.authorities.iter().any(|r| r.rtype() == TYPE_SRV));
    }
    let ann: Vec<_> = sent.iter().filter(|s| s.3.response).collect();
    assert_eq!(ann.len(), 2);
    assert_eq!(ann[1].0 - ann[0].0, Duration::from_secs(1));
    assert!(ann[0].0 - probes[2].0 >= Duration::from_millis(250));
    let a = &ann[0].3;
    let all: Vec<&Record> = a.answers.iter().chain(&a.additionals).collect();
    let has = |name: &str, data: Rdata| all.iter().any(|r| r.name == n(name) && r.data == data);
    assert!(has("_matterc._udp.local", Rdata::Ptr(instance())));
    for sub in ["_L840", "_S3", "_V65521", "_CM"] {
        assert!(
            has(
                &format!("{sub}._sub._matterc._udp.local"),
                Rdata::Ptr(instance())
            ),
            "{sub}"
        );
    }
    assert!(has(
        "DD200C20D25AE5F7._matterc._udp.local",
        Rdata::Srv {
            priority: 0,
            weight: 0,
            port: 5540,
            target: n(HOST)
        }
    ));
    assert!(has(HOST, Rdata::Aaaa(addr(0xa))));
    assert!(has(HOST, Rdata::Aaaa("fd00::a".parse().unwrap())));
    assert!(has(
        HOST,
        Rdata::Nsec {
            next: n(HOST),
            types: vec![TYPE_AAAA]
        }
    ));
    assert!(!all.iter().any(|r| r.rtype() == TYPE_A));
    // Unique records carry the cache-flush bit; shared PTRs do not.
    for r in &all {
        assert_eq!(r.cache_flush, r.rtype() != TYPE_PTR, "{r:?}");
    }
    assert!(
        l.r_events
            .iter()
            .any(|(_, e)| *e == ResponderEvent::Announced(instance()))
    );
}

/// Browsing the service and its subtypes, and resolving an instance by
/// SRV and TXT query (CORE-4.3.2.8-007); the querier uses the AAAA
/// records (CORE-4.3-001) and the TXT keys.
// req: CORE-4.3-001, CORE-4.3-005, CORE-4.3.2.8-007
#[test]
fn browse_and_resolve() {
    let (mut l, _) = published();
    let q = l.querier(0xb);
    let now = l.now;
    let all = l.q(q).browse(n("_matterc._udp.local"), now);
    let long = l.q(q).browse(n("_L840._sub._matterc._udp.local"), now);
    let short = l.q(q).browse(n("_S3._sub._matterc._udp.local"), now);
    let other = l.q(q).browse(n("_L841._sub._matterc._udp.local"), now);
    l.run(Duration::from_millis(500));
    for id in [all, long, short] {
        assert!(l.q_events.contains(&QuerierEvent::Added {
            query: id,
            instance: instance()
        }));
    }
    assert!(
        !l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Added { query, .. } if *query == other))
    );

    let mark = l.log.len();
    let now = l.now;
    let res = l.q(q).resolve(instance(), now);
    l.settle();
    // Everything needed came with the browse answers: resolved at once.
    let resolved = l
        .q_events
        .iter()
        .find_map(|e| match e {
            QuerierEvent::Resolved { query, service } if *query == res => Some(service.clone()),
            _ => None,
        })
        .expect("resolved from cache");
    assert_eq!(resolved.port, 5540);
    assert_eq!(resolved.host, n(HOST));
    assert_eq!(resolved.addresses.len(), 2);
    assert!(
        resolved
            .addresses
            .iter()
            .all(|a| a.scope_id() == SCOPE && a.port() == 5540)
    );
    let txt = CommissionableTxt::parse(&resolved.txt);
    assert_eq!(txt.discriminator, Some(840));
    assert_eq!(txt.mode, CommissioningMode::Basic);
    // The resolve's query asks for SRV and TXT, not PTR, with known
    // answers so the responder stays quiet (RFC 6762, 7.1).
    l.run(Duration::from_millis(500));
    let query = l.log[mark..]
        .iter()
        .find(|s| s.1 == 0xb && !s.3.response)
        .unwrap();
    assert!(
        query
            .3
            .questions
            .iter()
            .any(|q| q.qtype == TYPE_SRV && q.name == instance())
    );
    assert!(!query.3.questions.iter().any(|q| q.qtype == TYPE_PTR));
    assert!(!query.3.answers.is_empty());
    assert!(!l.log[mark..].iter().any(|s| s.1 == 0xa));
}

/// RFC 6762, 5.2: continuous querying at intervals of 1 s, doubling.
#[test]
fn continuous_query_intervals() {
    let mut l = Link::new();
    let q = l.querier(0xb);
    let now = l.now;
    l.q(q).browse(n("_matter._tcp.local"), now);
    l.run(Duration::from_secs(20));
    let times: Vec<Instant> = l.log.iter().map(|s| s.0).collect();
    assert_eq!(times.len(), 5);
    assert!(times[0] - now >= Duration::from_millis(20));
    assert!(times[0] - now <= Duration::from_millis(120));
    let gaps: Vec<u64> = times.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
    assert_eq!(gaps, [1, 2, 4, 8]);
}

fn query(name: &str, qtype: u16) -> Message {
    let mut m = Message::query();
    m.questions.push(Question::new(n(name), qtype));
    m
}

/// RFC 6762, 7.1: a known answer with at least half its TTL left is not
/// repeated; one with less is.
// req: CORE-4.3.2.8-006
#[test]
fn known_answer_suppression() {
    let (mut l, _) = published();
    let mark = l.log.len();
    let mut m = query("_matterc._udp.local", TYPE_PTR);
    m.answers.push(Record::new(
        n("_matterc._udp.local"),
        4500,
        Rdata::Ptr(instance()),
    ));
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.run(Duration::from_secs(2));
    assert!(l.log[mark..].iter().all(|s| s.1 != 0xa));

    m.answers[0].ttl = 2000;
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.run(Duration::from_millis(200));
    let resp = &l.log[mark..].iter().find(|s| s.1 == 0xa).unwrap();
    assert_eq!(resp.2, Destination::Multicast);
    // A shared answer waits 20 to 120 ms (RFC 6762, 6).
    let delay = resp.0 - (l.now - Duration::from_millis(200));
    assert!(delay >= Duration::from_millis(20) && delay <= Duration::from_millis(120));
    // The PTR answer brings SRV, TXT and the host's addresses.
    assert!(resp.3.additionals.iter().any(|r| r.rtype() == TYPE_SRV));
    assert!(resp.3.additionals.iter().any(|r| r.rtype() == TYPE_TXT));
    assert!(resp.3.additionals.iter().any(|r| r.rtype() == TYPE_AAAA));
}

/// RFC 6762, 6: a TXT answer for an instance brings the instance's SRV
/// and the host's addresses, so a resolver asking for TXT alone can use
/// the service.
#[test]
fn txt_answer_brings_srv_and_addresses() {
    let (mut l, _) = published();
    l.run(Duration::from_secs(2));
    let mark = l.log.len();
    let m = query("DD200C20D25AE5F7._matterc._udp.local", TYPE_TXT);
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.settle();
    let resp = &l.log[mark..].iter().find(|s| s.1 == 0xa).unwrap();
    assert!(resp.3.answers.iter().all(|r| r.rtype() == TYPE_TXT));
    assert!(resp.3.additionals.iter().any(|r| r.rtype() == TYPE_SRV));
    assert!(resp.3.additionals.iter().any(|r| r.rtype() == TYPE_AAAA));
}

/// RFC 6762, 6: an answer of unique records only goes at once, and the
/// same record is not multicast twice within a second.
// req: CORE-13.6.6-001
#[test]
fn unique_answers_and_rate_limit() {
    let (mut l, _) = published();
    l.run(Duration::from_secs(2));
    let mark = l.log.len();
    let m = query("DD200C20D25AE5F7._matterc._udp.local", TYPE_SRV);
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.settle();
    assert_eq!(l.log[mark..].iter().filter(|s| s.1 == 0xa).count(), 1);
    assert_eq!(l.log[mark..].iter().find(|s| s.1 == 0xa).unwrap().0, l.now);
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.run(Duration::from_millis(500));
    assert_eq!(l.log[mark..].iter().filter(|s| s.1 == 0xa).count(), 1);
    l.run(Duration::from_millis(600));
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.settle();
    assert_eq!(l.log[mark..].iter().filter(|s| s.1 == 0xa).count(), 2);
}

/// RFC 6762, 5.4: a QU question gets a unicast response.
#[test]
fn unicast_response() {
    let (mut l, _) = published();
    let mark = l.log.len();
    let mut m = query("DD200C20D25AE5F7._matterc._udp.local", TYPE_SRV);
    m.questions[0].unicast_response = true;
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.settle();
    let r = l.log[mark..].iter().find(|s| s.1 == 0xa).unwrap();
    assert_eq!(r.2, Destination::Unicast(sock(0xc, MDNS_PORT)));
    assert_eq!(r.3.answers[0].rtype(), TYPE_SRV);
    assert!(r.3.additionals.iter().any(|r| r.rtype() == TYPE_AAAA));
}

/// RFC 6762, 6.7: a query from a port other than 5353 gets a unicast
/// reply echoing the ID and question, with TTLs of at most 10 s and no
/// cache-flush bits.
#[test]
fn legacy_unicast() {
    let (mut l, _) = published();
    let mark = l.log.len();
    let mut m = query("_matterc._udp.local", TYPE_PTR);
    m.id = 0x1234;
    l.deliver(0xc, 40000, Destination::Multicast, &m.encode().unwrap());
    l.settle();
    let r = &l.log[mark..].iter().find(|s| s.1 == 0xa).unwrap();
    assert_eq!(r.2, Destination::Unicast(sock(0xc, 40000)));
    assert_eq!(r.3.id, 0x1234);
    assert_eq!(r.3.questions, m.questions);
    for rec in r.3.answers.iter().chain(&r.3.additionals) {
        assert!(rec.ttl <= 10 && !rec.cache_flush);
    }
}

/// RFC 6762, 6.1: asking for the host's A record gets the NSEC record
/// saying the host has only AAAA records.
#[test]
fn negative_answer_for_ipv4() {
    let (mut l, _) = published();
    l.run(Duration::from_secs(2));
    let mark = l.log.len();
    let m = query(HOST, TYPE_A);
    l.deliver(0xc, MDNS_PORT, Destination::Multicast, &m.encode().unwrap());
    l.run(Duration::from_millis(200));
    let r = &l.log[mark..].iter().find(|s| s.1 == 0xa).unwrap();
    assert!(r.3.answers.is_empty());
    assert_eq!(
        r.3.additionals[0].data,
        Rdata::Nsec {
            next: n(HOST),
            types: vec![TYPE_AAAA]
        }
    );
}

/// CORE-4.3-001, CORE-4.3-003, CORE-2.5.6.4-001: A records are tolerated
/// and ignored; responses from ports other than 5353 are not Multicast DNS.
// req: CORE-4.3-001, CORE-4.3-003, CORE-2.5.6.4-001, CORE-2.5.6.1-001
#[test]
fn querier_ignores_ipv4_and_foreign_ports() {
    let mut l = Link::new();
    let q = l.querier(0xb);
    let now = l.now;
    let id = l.q(q).resolve(n("X._matter._tcp.local"), now);
    let mut resp = Message::response();
    resp.answers.push(
        Record::new(
            n("X._matter._tcp.local"),
            120,
            Rdata::Srv {
                priority: 0,
                weight: 0,
                port: 5540,
                target: n("H.local"),
            },
        )
        .unique(),
    );
    resp.answers.push(Record::new(
        n("H.local"),
        120,
        Rdata::A("192.0.2.1".parse().unwrap()),
    ));
    l.deliver(
        0xc,
        MDNS_PORT,
        Destination::Multicast,
        &resp.encode().unwrap(),
    );
    l.settle();
    assert!(
        !l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Resolved { .. }))
    );
    resp.answers
        .push(Record::new(n("H.local"), 120, Rdata::Aaaa(addr(0xc))));
    l.deliver(0xc, 40000, Destination::Multicast, &resp.encode().unwrap());
    l.settle();
    assert!(
        !l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Resolved { .. }))
    );
    l.deliver(
        0xc,
        MDNS_PORT,
        Destination::Multicast,
        &resp.encode().unwrap(),
    );
    l.settle();
    let got = l.q_events.iter().find_map(|e| match e {
        QuerierEvent::Resolved { query, service } if *query == id => Some(service.clone()),
        _ => None,
    });
    let got = got.unwrap();
    assert_eq!(
        got.addresses,
        [SocketAddrV6::new(addr(0xc), 5540, 0, SCOPE)]
    );
    assert!(got.txt.is_empty());
}

/// CORE-4.3.1.3-002: leaving Commissioning Mode withdraws `_CM` with a
/// goodbye; the new TXT is announced and seen by a querier.
// req: CORE-4.3.1.3-002
#[test]
fn updates_and_goodbyes() {
    let (mut l, r) = published();
    let q = l.querier(0xb);
    let now = l.now;
    let cm = l.q(q).browse(n("_CM._sub._matterc._udp.local"), now);
    let res = l.q(q).resolve(instance(), now);
    l.run(Duration::from_secs(1));
    assert!(l.q_events.contains(&QuerierEvent::Added {
        query: cm,
        instance: instance()
    }));

    let mark = l.log.len();
    let spec = commissionable(INSTANCE, 5540, CommissioningMode::Off);
    let now = l.now;
    l.r(r)
        .update(
            COMMISSIONABLE_SERVICE,
            INSTANCE,
            spec.subtypes,
            spec.txt,
            now,
        )
        .unwrap();
    l.run(Duration::from_secs(3));
    let bye = l.log[mark..].iter().find(|s| s.1 == 0xa).unwrap();
    assert_eq!(bye.3.answers.len(), 1);
    assert_eq!(bye.3.answers[0].name, n("_CM._sub._matterc._udp.local"));
    assert_eq!(bye.3.answers[0].ttl, 0);
    assert!(l.q_events.contains(&QuerierEvent::Removed {
        query: cm,
        instance: instance()
    }));
    let last = l
        .q_events
        .iter()
        .rev()
        .find_map(|e| match e {
            QuerierEvent::Resolved { query, service } if *query == res => Some(service.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        CommissionableTxt::parse(&last.txt).mode,
        CommissioningMode::Off
    );

    // Withdrawing sends goodbyes for everything; the querier drops it a
    // second later (RFC 6762, 10.1).
    let now = l.now;
    let all = l.q(q).browse(n("_matterc._udp.local"), now);
    l.run(Duration::from_millis(500));
    l.r(r).withdraw(COMMISSIONABLE_SERVICE, INSTANCE).unwrap();
    l.run(Duration::from_secs(2));
    assert!(l.q_events.contains(&QuerierEvent::Removed {
        query: all,
        instance: instance()
    }));
    assert!(l.q_events.contains(&QuerierEvent::Unresolved {
        query: res,
        instance: instance()
    }));
}

/// RFC 6762, 10.2: new addresses replace the old ones in a querier's
/// cache a second after the cache-flush announcement.
#[test]
fn address_change() {
    let (mut l, r) = published();
    let q = l.querier(0xb);
    let now = l.now;
    let res = l.q(q).resolve(instance(), now);
    l.run(Duration::from_secs(2));
    let now = l.now;
    l.r(r).set_addresses(vec![addr(0xaa)], now);
    l.run(Duration::from_secs(3));
    let last = l
        .q_events
        .iter()
        .rev()
        .find_map(|e| match e {
            QuerierEvent::Resolved { query, service } if *query == res => Some(service.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        last.addresses,
        [SocketAddrV6::new(addr(0xaa), 5540, 0, SCOPE)]
    );
}

/// CORE-4.3.1-006, CORE-4.3.1-007: a second responder claiming a
/// published instance name with different data finds the conflict while
/// probing and is told to pick a new name.
// req: CORE-4.3.1-006, CORE-4.3.1-007
#[test]
fn instance_name_conflict() {
    let (mut l, a) = published();
    let b = l.responder(0xb, "AABBCCDDEEFF.local", vec![addr(0xb)]);
    let now = l.now;
    l.r(b)
        .register(
            commissionable(INSTANCE, 5541, CommissioningMode::Basic),
            now,
        )
        .unwrap();
    l.run(Duration::from_secs(3));
    assert!(
        l.r_events
            .contains(&(0xb, ResponderEvent::Conflict(instance())))
    );
    assert_eq!(l.r(b).services().count(), 0);
    // The first owner keeps its name.
    assert!(l.r(a).is_ready());
    assert!(
        !l.r_events
            .iter()
            .any(|(at, e)| *at == 0xa && matches!(e, ResponderEvent::Conflict(_)))
    );
}

/// RFC 6762, 8.2: two hosts probing for the same name at once; the one
/// with the lexicographically later data wins, the other is told.
#[test]
fn simultaneous_probe_tie_break() {
    let mut l = Link::new();
    let a = l.responder(0xa, "AAAAAAAAAAAA.local", vec![addr(0xa)]);
    let b = l.responder(0xb, "BBBBBBBBBBBB.local", vec![addr(0xb)]);
    let now = l.now;
    l.r(a)
        .register(
            commissionable(INSTANCE, 1000, CommissioningMode::Basic),
            now,
        )
        .unwrap();
    l.r(b)
        .register(
            commissionable(INSTANCE, 2000, CommissioningMode::Basic),
            now,
        )
        .unwrap();
    l.run(Duration::from_secs(6));
    // Port 2000 sorts after port 1000 in the SRV data.
    assert!(
        l.r_events
            .contains(&(0xa, ResponderEvent::Conflict(instance())))
    );
    assert!(
        l.r_events
            .contains(&(0xb, ResponderEvent::Announced(instance())))
    );
}

/// CORE-4.3.3-003: the `_matterd._udp` port differs from the others.
// req: CORE-4.3.3-003
#[test]
fn commissioner_port_must_differ() {
    let (mut l, r) = published();
    let now = l.now;
    let spec =
        commissioner_service("0011223344556677".into(), 5540, &CommissionerTxt::default()).unwrap();
    assert_eq!(
        l.r(r).register(spec.clone(), now),
        Err(RegisterError::CommissionerPort)
    );
    let spec = ServiceSpec { port: 5550, ..spec };
    assert_eq!(l.r(r).register(spec, now), Ok(()));
}

/// Service type enumeration (RFC 6763, 9) lists the Matter service types.
#[test]
fn service_type_enumeration() {
    let (mut l, _) = published();
    let q = l.querier(0xb);
    let now = l.now;
    let id = l.q(q).browse(n("_services._dns-sd._udp.local"), now);
    l.run(Duration::from_millis(500));
    assert!(l.q_events.contains(&QuerierEvent::Added {
        query: id,
        instance: n("_matterc._udp.local")
    }));
}

/// An operational service: `_I<cfid>` browse finds it (CORE-4.3.2.8-005).
// req: CORE-4.3.2.8-004, CORE-4.3.2.8-005, CORE-4.3.2.4-001
#[test]
fn operational_service_by_fabric() {
    let mut l = Link::new();
    let r = l.responder(0xa, HOST, vec![addr(0xa)]);
    let now = l.now;
    let spec = operational_service(
        0x87E1_B004_E235_A130,
        0x8FC7_7724_01CD_0696,
        5540,
        &OperationalTxt::default(),
    )
    .unwrap();
    l.r(r).register(spec, now).unwrap();
    l.run(Duration::from_secs(3));
    let q = l.querier(0xb);
    let now = l.now;
    let id = l
        .q(q)
        .browse(n("_I87E1B004E235A130._sub._matter._tcp.local"), now);
    let res = l.q(q).resolve(
        n("87E1B004E235A130-8FC7772401CD0696._matter._tcp.local"),
        now,
    );
    l.run(Duration::from_millis(500));
    assert!(
        l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Added { query, .. } if *query == id))
    );
    assert!(l.q_events.iter().any(|e| matches!(e, QuerierEvent::Resolved { query, service } if *query == res && service.port == 5540 && service.txt == [Vec::<u8>::new()])));
}

/// CORE-4.3.1.1-002, CORE-4.3.2.4-004: when the link-layer address
/// rotates, the host name follows; the old name's records are withdrawn
/// and the SRV record points at the new one.
// req: CORE-4.3.1.1-002, CORE-4.3.2.4-004
#[test]
fn host_name_rotation() {
    let (mut l, r) = published();
    let q = l.querier(0xb);
    let now = l.now;
    let res = l.q(q).resolve(instance(), now);
    l.run(Duration::from_secs(1));
    let mark = l.log.len();
    let now = l.now;
    l.r(r)
        .set_host(host_name(&[2, 0, 0, 0, 0, 1]).unwrap(), now);
    l.run(Duration::from_secs(4));
    let bye = &l.log[mark].3;
    assert!(bye.answers.iter().all(|r| r.ttl == 0));
    assert!(
        bye.answers
            .iter()
            .any(|r| r.name == n(HOST) && r.rtype() == TYPE_AAAA)
    );
    assert!(bye.answers.iter().any(|r| r.rtype() == TYPE_SRV));
    let last = l
        .q_events
        .iter()
        .rev()
        .find_map(|e| match e {
            QuerierEvent::Resolved { query, service } if *query == res => Some(service.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(last.host, n("020000000001.local"));
    assert!(l.r(r).is_ready());
}

/// CORE-4.3.2.5-001, -002, -003: `_IC` is published only while IC=1 and
/// withdrawn with a goodbye when commissioning completes.
// req: CORE-4.3.2.5-001, CORE-4.3.2.5-002, CORE-4.3.2.5-003
#[test]
fn incomplete_commissioning_subtype() {
    let mut l = Link::new();
    let r = l.responder(0xa, HOST, vec![addr(0xa)]);
    let now = l.now;
    // Not using NFC-based commissioning: no IC key, no _IC.
    let plain = operational_service(1, 2, 5540, &OperationalTxt::default()).unwrap();
    assert!(!plain.subtypes.contains(&"_IC".to_string()));
    let waiting = OperationalTxt {
        incomplete_commissioning: Some(true),
        ..Default::default()
    };
    let spec = operational_service(1, 2, 5540, &waiting).unwrap();
    l.r(r).register(spec.clone(), now).unwrap();
    l.run(Duration::from_secs(3));
    let q = l.querier(0xb);
    let now = l.now;
    let ic = l.q(q).browse(n("_IC._sub._matter._tcp.local"), now);
    l.run(Duration::from_millis(500));
    assert!(
        l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Added { query, .. } if *query == ic))
    );
    let done = OperationalTxt {
        incomplete_commissioning: Some(false),
        ..Default::default()
    };
    let after = operational_service(1, 2, 5540, &done).unwrap();
    let now = l.now;
    l.r(r)
        .update(
            OPERATIONAL_SERVICE,
            &spec.instance,
            after.subtypes,
            after.txt,
            now,
        )
        .unwrap();
    l.run(Duration::from_secs(2));
    assert!(
        l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Removed { query, .. } if *query == ic))
    );
}

/// 4.3.2.8: a resolved peer stays cached, so its last-known address is
/// used without asking again; a resolve can be asked again at once when
/// that address stops answering; and a cached record says nothing about
/// whether the peer is alive, as it lasts its TTL after the peer goes
/// quiet.
// req: CORE-4.3.2.8-001, CORE-4.3.2.8-002, CORE-4.3.2.8-003, CORE-4.3.2.8-008
#[test]
fn cached_addresses_and_requery() {
    let (mut l, _) = published();
    let q = l.querier(0xb);
    let now = l.now;
    let first = l.q(q).resolve(instance(), now);
    l.run(Duration::from_secs(1));
    l.q(q).stop(first);
    // The responder goes silent.
    l.responders.clear();
    let now = l.now;
    let again = l.q(q).resolve(instance(), now);
    l.settle();
    assert!(
        l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Resolved { query, .. } if *query == again))
    );
    // Asking again goes out at once.
    let mark = l.log.len();
    let now = l.now;
    l.q(q).requery(again, now);
    l.settle();
    let sent = &l.log[mark..];
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, now);
    assert!(sent[0].3.questions.iter().any(|q| q.qtype == TYPE_SRV));
    // Still resolved a minute later, with nobody answering.
    l.run(Duration::from_secs(60));
    assert!(
        !l.q_events
            .iter()
            .any(|e| matches!(e, QuerierEvent::Unresolved { .. }))
    );
}
