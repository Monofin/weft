use super::*;
use weft_message::header::{FixedHeader, MessageHeader};

const IM: ProtocolId = ProtocolId::INTERACTION_MODEL;
const PASSCODE: u32 = 20202021;

fn addr(n: u16) -> SocketAddr {
    SocketAddr::from(([0xfe80, 0, 0, 0, 0, 0, 0, n], 5540))
}

fn manager(tag: &[u8]) -> SessionManager {
    let mut l = MessageLayer::new(Drbg::instantiate(&[9; 32], tag, b"manager test"));
    l.register_protocol(IM);
    SessionManager::new(l, SessionParameters::local())
}

fn window() -> PaseWindow {
    let pbkdf = PbkdfParams {
        iterations: 1000,
        salt: b"SPAKE2P Key Salt".to_vec(),
    };
    PaseWindow {
        verifier: VerifierValues::derive(PASSCODE, &pbkdf).unwrap(),
        pbkdf,
    }
}

/// Nodes on a lossless link, each at `addr(i + 1)`.
struct Net {
    nodes: Vec<SessionManager>,
    now: Instant,
    /// Every datagram sent, as (from, to, bytes).
    log: Vec<(usize, usize, Vec<u8>)>,
    /// Datagrams from these nodes are lost.
    mute: Vec<usize>,
}

impl Net {
    fn new(n: usize) -> Self {
        Self {
            nodes: (0..n).map(|i| manager(&[i as u8])).collect(),
            now: Instant::now(),
            log: Vec::new(),
            mute: Vec::new(),
        }
    }

    /// Delivers datagrams until none are left.
    fn run(&mut self) {
        loop {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                while let Some(t) = self.nodes[i].poll_transmit() {
                    moved = true;
                    let to = (0..self.nodes.len())
                        .find(|j| addr(*j as u16 + 1) == t.to)
                        .expect("known peer");
                    self.log.push((i, to, t.data.clone()));
                    if !self.mute.contains(&i) {
                        let from = addr(i as u16 + 1);
                        self.nodes[to].receive(&t.data, from, self.now);
                    }
                }
            }
            if !moved {
                return;
            }
        }
    }

    /// Moves the clock on by `d`, running every timer on the way.
    fn advance(&mut self, d: Duration) {
        let end = self.now + d;
        loop {
            let next = self.nodes.iter().filter_map(|n| n.poll_timeout()).min();
            match next {
                Some(t) if t <= end => {
                    self.now = self.now.max(t);
                    for n in &mut self.nodes {
                        n.handle_timeout(self.now);
                    }
                    self.run();
                }
                _ => break,
            }
        }
        self.now = end;
    }

    fn events(&mut self, i: usize) -> Vec<SessionEvent> {
        std::iter::from_fn(|| self.nodes[i].poll_event()).collect()
    }
}

fn established(evs: &[SessionEvent]) -> Option<SessionHandle> {
    evs.iter().find_map(|e| match e {
        SessionEvent::PaseEstablished { session, .. } => Some(*session),
        _ => None,
    })
}

/// Node 0 commissions node 1.
fn commission(net: &mut Net, from: usize, to: usize) -> (SessionHandle, SessionHandle) {
    net.nodes[to].open_pase_window(window());
    let now = net.now;
    net.nodes[from]
        .start_pase(addr(to as u16 + 1), PASSCODE, None, now)
        .unwrap();
    net.run();
    let a = established(&net.events(from)).expect("initiator established");
    let b = established(&net.events(to)).expect("responder established");
    (a, b)
}

fn send_im(net: &mut Net, node: usize, session: SessionHandle, payload: &[u8]) {
    let now = net.now;
    let l = net.nodes[node].layer();
    let ex = l.new_exchange(session).unwrap();
    l.send(
        ex,
        Outgoing {
            protocol: IM,
            opcode: 0x02,
            payload,
            reliable: true,
        },
        now,
    )
    .unwrap();
}

fn im_messages(evs: &[SessionEvent]) -> Vec<&Received> {
    evs.iter()
        .filter_map(|e| match e {
            SessionEvent::Layer(Event::Message(m)) if m.protocol == IM => Some(m),
            _ => None,
        })
        .collect()
}

/// The header of a datagram.
fn header(data: &[u8]) -> MessageHeader {
    MessageHeader::decode(data).unwrap().0
}

/// The message header, payload header and payload of an unsecured
/// datagram.
fn unsecured(data: &[u8]) -> (MessageHeader, weft_message::PayloadHeader, &[u8]) {
    let (h, n) = MessageHeader::decode(data).unwrap();
    let (ph, m) = weft_message::PayloadHeader::decode(&data[n..]).unwrap();
    (h, ph, &data[n + m..])
}

// A commissioner and commissionee run PASE over MRP on an unsecured
// session, then exchange application data in the new session.
// req: CORE-4.14.1.2-001, CORE-4.14.1.2-002, CORE-4.14.1.2-003, CORE-4.14.1.2-004, CORE-4.14.1.2-005
// req: CORE-4.14.1.2-008, CORE-4.14.1.2-009, CORE-4.14.1.2-019, CORE-4.14.1.2-020, CORE-4.14.1.2-026
// req: CORE-4.14.1.2-027, CORE-4.14.1.2-028, CORE-4.14.1.2-031, CORE-4.14.1.2-034, CORE-4.14.1.2-035
// req: CORE-4.14.1.2-037, CORE-4.14.1.2-038, CORE-4.14.1.2-040, CORE-4.14.1.2-041
// req: CORE-4.13.2.2-001, CORE-4.13.2.2-002, CORE-4.13.2.4-001, CORE-4.13.2.4-002
// req: CORE-4.13.3.1-001, CORE-4.13.3.1-002, CORE-4.13.3.1-003, CORE-4.13.3.1-004
// req: CORE-4.13.3.1-005, CORE-4.13.3.1-006, CORE-4.13.2-002, CORE-4.11.1.3-001, CORE-4.11.1.3-002
#[test]
fn pase_over_the_wire() {
    let mut net = Net::new(2);
    let (a, b) = commission(&mut net, 0, 1);

    // Five PASE messages and PakeFinished, all unsecured, Session ID 0,
    // all reliable; initiator messages carry S, responder ones DSIZ=1.
    let pase: Vec<_> = net
        .log
        .iter()
        .filter(|(_, _, d)| FixedHeader::parse(d).unwrap().is_unsecured())
        .collect();
    let ops: Vec<(usize, u8, bool)> = pase
        .iter()
        .filter_map(|(from, _, d)| {
            let (h, ph, _) = unsecured(d);
            assert_eq!(h.session_id, 0);
            assert_eq!(h.session_type, weft_message::SessionType::Unicast);
            assert_eq!(ph.protocol, ProtocolId::SECURE_CHANNEL);
            if *from == 0 {
                assert!(h.source.is_some());
                assert_eq!(h.destination, weft_message::Destination::None);
            } else {
                assert!(h.source.is_none());
                assert!(matches!(h.destination, weft_message::Destination::Node(_)));
            }
            (ph.opcode != opcode::MRP_STANDALONE_ACK).then_some((*from, ph.opcode, ph.reliable))
        })
        .collect();
    assert_eq!(
        ops,
        [
            (0, opcode::PBKDF_PARAM_REQUEST, true),
            (1, opcode::PBKDF_PARAM_RESPONSE, true),
            (0, opcode::PASE_PAKE1, true),
            (1, opcode::PASE_PAKE2, true),
            (0, opcode::PASE_PAKE3, true),
            (1, opcode::STATUS_REPORT, true),
        ]
    );

    // Each side's Peer Session ID is the other's Local Session ID.
    assert_eq!(net.nodes[0].establishment(a), Some(Establishment::Pase));
    assert_eq!(net.nodes[1].establishment(b), Some(Establishment::Pase));

    // Application data, encrypted both ways.
    net.log.clear();
    send_im(&mut net, 0, a, b"hello");
    net.run();
    let evs = net.events(1);
    let got = im_messages(&evs);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].payload, b"hello");
    assert_eq!(got[0].session, b);
    assert_eq!(got[0].fabric_index, 0);
    assert_eq!(got[0].peer_node_id, 0);
    let first = &net.log[0].2;
    assert!(!FixedHeader::parse(first).unwrap().is_unsecured());
    assert_ne!(header(first).session_id, 0);

    send_im(&mut net, 1, b, b"world");
    net.run();
    let evs = net.events(0);
    assert_eq!(im_messages(&evs)[0].payload, b"world");
}

// req: CORE-4.14.1.2-021, CORE-4.14.1.2-029, CORE-4.14.1.2-032
#[test]
fn wrong_passcode_fails_both_sides() {
    let mut net = Net::new(2);
    net.nodes[1].open_pase_window(window());
    let now = net.now;
    net.nodes[0]
        .start_pase(addr(2), PASSCODE + 1, None, now)
        .unwrap();
    net.run();
    let ev0 = net.events(0);
    let ev1 = net.events(1);
    assert!(established(&ev0).is_none() && established(&ev1).is_none());
    // The responder finds cA wrong and sends INVALID_PARAMETER... unless the
    // initiator finds cB wrong first, which it does: cB depends on the
    // passcode too. Either way both sides fail.
    assert!(ev0.iter().any(|e| matches!(e, SessionEvent::PaseFailed(_))));
    assert!(ev1.iter().any(|e| matches!(e, SessionEvent::PaseFailed(_))));
    assert_eq!(net.nodes[0].secure_session_count(), 0);
    assert_eq!(net.nodes[1].secure_session_count(), 0);
    // The window stays open for another try.
    assert!(net.nodes[1].pase_window_open());
    // ... which succeeds.
    let now = net.now;
    net.nodes[0]
        .start_pase(addr(2), PASSCODE, None, now)
        .unwrap();
    net.run();
    assert!(established(&net.events(0)).is_some());
}

// The initiator knows the PBKDF parameters (from the onboarding payload).
// req: CORE-4.14.1.2-016, CORE-4.14.1.2-017, CORE-4.14.1.2-024
#[test]
fn pase_with_known_parameters() {
    let mut net = Net::new(2);
    net.nodes[1].open_pase_window(window());
    let now = net.now;
    net.nodes[0]
        .start_pase(addr(2), PASSCODE, Some(window().pbkdf), now)
        .unwrap();
    net.run();
    assert!(established(&net.events(0)).is_some());
}

// No commissioning window: passcodeId 0 names no verifier.
// req: CORE-4.14.1.2-015
#[test]
fn no_window_invalid_parameter() {
    let mut net = Net::new(2);
    let now = net.now;
    net.nodes[0]
        .start_pase(addr(2), PASSCODE, None, now)
        .unwrap();
    net.run();
    let ev = net.events(0);
    assert!(
        ev.contains(&SessionEvent::PaseFailed(EstablishFailure::Peer(
            invalid_parameter()
        )))
    );
}

// A second commissioner while PASE is in progress gets BUSY with the time
// left, and no message other than PBKDFParamRequest ever draws BUSY.
// req: CORE-4.11.1.5-001, CORE-4.11.1.5-002, CORE-4.11.1.5-003, CORE-4.11.1.5-004
#[test]
fn busy_while_in_progress() {
    let mut net = Net::new(3);
    net.nodes[1].open_pase_window(window());
    // Node 0 gets as far as PBKDFParamResponse, then goes quiet.
    let now = net.now;
    net.nodes[0]
        .start_pase(addr(2), PASSCODE, None, now)
        .unwrap();
    net.mute.push(0);
    // Deliver node 0's request by hand, then mute it.
    let req = net.nodes[0].poll_transmit().unwrap();
    net.nodes[1].receive(&req.data, addr(1), now);
    while net.nodes[1].poll_transmit().is_some() {}
    net.now += Duration::from_secs(10);
    let now = net.now;
    net.nodes[2]
        .start_pase(addr(2), PASSCODE, None, now)
        .unwrap();
    net.run();
    let ev = net.events(2);
    assert!(ev.contains(&SessionEvent::PaseBusy(Duration::from_secs(50))));
    // The BUSY report was not reliable and went out on the request's
    // exchange.
    let (_, _, busy) = net.log.iter().find(|(f, t, _)| *f == 1 && *t == 2).unwrap();
    let (h, ph, payload) = unsecured(busy);
    assert!(h.source.is_none());
    assert!(!ph.reliable);
    assert_eq!(ph.opcode, opcode::STATUS_REPORT);
    let r = StatusReport::decode(payload).unwrap();
    assert_eq!(r.general, GeneralCode::BUSY);
    assert_eq!(r.data, 50_000u16.to_le_bytes());
}

// The commissionee waits 60 s for PASE to finish, then ends it with
// INVALID_PARAMETER. The initiator here is a bare message layer that
// acknowledges PBKDFParamResponse and then says nothing.
// req: CORE-5.5-009, CORE-5.5-010
#[test]
fn pase_times_out_after_60s() {
    let mut res = manager(b"responder");
    res.open_pase_window(window());
    let mut ini = MessageLayer::new(Drbg::instantiate(&[9; 32], b"bare", b"manager test"));
    ini.register_protocol(ProtocolId::SECURE_CHANNEL);
    let mut now = Instant::now();
    let s = ini.open_unsecured_session(addr(2), MrpParameters::default(), now);
    let ex = ini.new_exchange(s).unwrap();
    let (_, req) = PaseInitiator::start(PASSCODE, None, 7, &SessionParameters::local(), ini.drbg());
    let msg = Outgoing {
        protocol: ProtocolId::SECURE_CHANNEL,
        opcode: opcode::PBKDF_PARAM_REQUEST,
        payload: &req,
        reliable: true,
    };
    ini.send(ex, msg, now).unwrap();
    let start = now;
    let mut failed = None;
    let mut last_report = None;
    while now < start + Duration::from_secs(70) {
        while let Some(t) = ini.poll_transmit() {
            res.receive(&t.data, addr(1), now);
        }
        while let Some(t) = res.poll_transmit() {
            let (_, ph, payload) = unsecured(&t.data);
            if ph.opcode == opcode::STATUS_REPORT {
                last_report = Some(StatusReport::decode(payload).unwrap());
            }
            ini.receive(&t.data, addr(2), now);
        }
        while ini.poll_event().is_some() {}
        while let Some(e) = res.poll_event() {
            if let SessionEvent::PaseFailed(f) = e {
                failed.get_or_insert((f, now - start));
            }
        }
        let next = [ini.poll_timeout(), res.poll_timeout()]
            .into_iter()
            .flatten()
            .min();
        now = next
            .unwrap_or(now + Duration::from_secs(1))
            .max(now + Duration::from_millis(1));
        ini.handle_timeout(now);
        res.handle_timeout(now);
    }
    let (why, at) = failed.expect("the attempt ended");
    assert_eq!(why, EstablishFailure::Timeout);
    assert!(
        at >= Duration::from_secs(60) && at < Duration::from_secs(61),
        "{at:?}"
    );
    assert_eq!(last_report, Some(invalid_parameter()));
}

// CloseSession: encrypted, a new exchange, no R Flag; both sides drop
// the session.
// req: CORE-4.11.1.4-001, CORE-4.11.1.4-002, CORE-4.11.1.4-003, CORE-4.11.1.3-003
#[test]
fn close_session_both_ways() {
    let mut net = Net::new(2);
    let (a, b) = commission(&mut net, 0, 1);
    net.log.clear();
    let now = net.now;
    net.nodes[1].close_session(b, now);
    assert_eq!(net.nodes[1].poll_timeout(), None, "nothing to retransmit");
    net.run();
    let (_, _, d) = &net.log[0];
    assert!(!FixedHeader::parse(d).unwrap().is_unsecured());
    assert_eq!(
        net.events(1),
        [SessionEvent::SessionClosed {
            session: b,
            by_peer: false,
            reason: CloseReason::Local,
        }]
    );
    assert!(net.events(0).contains(&SessionEvent::SessionClosed {
        session: a,
        by_peer: true,
        reason: CloseReason::ByPeer,
    }));
    assert_eq!(net.nodes[0].secure_session_count(), 0);
    assert!(net.nodes[0].layer().new_exchange(a).is_err());
}

// Out of resources: the least recently used session is evicted with
// CloseSession before PakeFinished goes out.
// req: CORE-4.11.1.1-001, CORE-4.14.1.2-033, CORE-4.14.1.2-036, CORE-4.13.3.1-007, CORE-4.13.3.1-008
#[test]
fn evicts_least_recently_used() {
    let mut net = Net::new(3);
    net.nodes[1].set_max_secure_sessions(1);
    let (a0, _) = commission(&mut net, 0, 1);
    net.now += Duration::from_secs(1);
    let (_, b2) = commission(&mut net, 2, 1);
    assert_eq!(net.nodes[1].secure_session_count(), 1);
    assert!(net.events(1).is_empty());
    assert!(net.events(0).contains(&SessionEvent::SessionClosed {
        session: a0,
        by_peer: true,
        reason: CloseReason::ByPeer,
    }));
    assert_eq!(net.nodes[1].establishment(b2), Some(Establishment::Pase));
}

// Only Secure Channel and UDC messages are taken unencrypted.
// req: CORE-4.13.2-005, CORE-4.13.2-001, CORE-4.13.2-003
#[test]
fn unencrypted_application_data_dropped() {
    let mut net = Net::new(2);
    let now = net.now;
    let l = net.nodes[0].layer();
    let s = l.open_unsecured_session(addr(2), MrpParameters::default(), now);
    let ex = l.new_exchange(s).unwrap();
    l.send(
        ex,
        Outgoing {
            protocol: IM,
            opcode: 2,
            payload: b"x",
            reliable: false,
        },
        now,
    )
    .unwrap();
    net.run();
    assert!(im_messages(&net.events(1)).is_empty());
}

// Session IDs are non-zero and never reused while in use, across PASE and
// CASE alike.
// req: CORE-4.13.2.4-003, CORE-4.13.2.4-004, CORE-4.14.1.2-012, CORE-4.14.1.2-022, CORE-4.14.1.2-011, CORE-4.14.1.2-013, CORE-4.14.1.2-023
#[test]
fn session_ids_unique_and_nonzero() {
    let mut m = manager(b"ids");
    let now = Instant::now();
    m.next_session_id = u16::MAX;
    assert_eq!(m.allocate_session_id(now), u16::MAX);
    assert_eq!(m.allocate_session_id(now), 1);
    let cfg = |id| SecureSessionConfig {
        establishment: Establishment::Case,
        role: Role::Responder,
        local_session_id: id,
        peer_session_id: 9,
        i2r_key: weft_crypto::SymmetricKey([1; 16]),
        r2i_key: weft_crypto::SymmetricKey([2; 16]),
        local_node_id: 1,
        peer_node_id: 2,
        fabric_index: 1,
        peer_address: addr(9),
        peer_mrp: MrpParameters::default(),
    };
    m.layer().add_secure_session(cfg(2), now).unwrap();
    m.layer().add_secure_session(cfg(3), now).unwrap();
    assert_eq!(m.allocate_session_id(now), 4);
}

// With every Session ID taken, the least recently used session goes.
// req: CORE-4.13.2.4-005
#[test]
fn exhausted_ids_evict() {
    // Plenty of DRBG calls: let it reseed from the system.
    let mut l = MessageLayer::new(Drbg::new(b"full"));
    l.register_protocol(IM);
    let mut m = SessionManager::new(l, SessionParameters::local());
    let t0 = Instant::now();
    for id in 1..=u16::MAX {
        let now = t0 + Duration::from_millis(id.into());
        let h = m
            .layer()
            .add_secure_session(
                SecureSessionConfig {
                    establishment: Establishment::Case,
                    role: Role::Responder,
                    local_session_id: id,
                    peer_session_id: 9,
                    i2r_key: weft_crypto::SymmetricKey([1; 16]),
                    r2i_key: weft_crypto::SymmetricKey([2; 16]),
                    local_node_id: 1,
                    peer_node_id: 2,
                    fabric_index: 1,
                    peer_address: addr(9),
                    peer_mrp: MrpParameters::default(),
                },
                now,
            )
            .unwrap();
        m.secure.insert(
            h,
            SecureMeta {
                info: SessionInfo {
                    establishment: Establishment::Case,
                    fabric_index: 1,
                    local_node_id: 1,
                    peer_node_id: 2,
                    peer_cats: Vec::new(),
                    resumed: false,
                },
                attestation_challenge: Zeroizing::new([0; 16]),
                peer_validity: None,
            },
        );
    }
    let id = m.allocate_session_id(t0 + Duration::from_secs(100));
    assert_eq!(id, 1, "the oldest session, ID 1, was evicted");
    assert_eq!(m.secure_session_count(), usize::from(u16::MAX) - 1);
}

// A silent responder: MRP gives up and the attempt ends.
#[test]
fn unreachable_peer_ends_attempt() {
    let mut net = Net::new(2);
    net.nodes[1].open_pase_window(window());
    net.mute.push(1);
    let now = net.now;
    net.nodes[0]
        .start_pase(addr(2), PASSCODE, None, now)
        .unwrap();
    net.run();
    net.advance(Duration::from_secs(30));
    assert!(
        net.events(0)
            .contains(&SessionEvent::PaseFailed(EstablishFailure::Unreachable))
    );
    // The initiator may try again at once.
    let now = net.now;
    assert!(
        net.nodes[0]
            .start_pase(addr(2), PASSCODE, None, now)
            .is_ok()
    );
}

// A retry after BUSY carries fresh random values.
// req: CORE-4.11.1.5-005
#[test]
fn retry_uses_fresh_randoms() {
    let mut m = manager(b"retry");
    let now = Instant::now();
    m.start_pase(addr(2), PASSCODE, None, now).unwrap();
    let first = m.poll_transmit().unwrap();
    m.fail_pase(None, EstablishFailure::Peer(invalid_parameter()), now);
    m.start_pase(addr(2), PASSCODE, None, now).unwrap();
    let second = m.poll_transmit().unwrap();
    let random = |d: &[u8]| {
        let el = crate::fields::decode(unsecured(d).2).unwrap();
        crate::fields::Fields::top(&el)
            .unwrap()
            .req_bytes(1, 32..=32, "r")
            .unwrap()
            .to_vec()
    };
    assert_ne!(random(&first.data), random(&second.data));
}

// The responder installs the session on Pake3, the initiator only on
// PakeFinished: until then it has nothing to encrypt with.
// req: CORE-4.14.1.2-007, CORE-4.14.1.2-030
#[test]
fn initiator_waits_for_pake_finished() {
    let mut net = Net::new(2);
    net.nodes[1].open_pase_window(window());
    let now = net.now;
    net.nodes[0]
        .start_pase(addr(2), PASSCODE, None, now)
        .unwrap();
    // Run everything except the responder's last datagram.
    while let Some(t) = net.nodes[0].poll_transmit() {
        net.nodes[1].receive(&t.data, addr(1), now);
        if net.nodes[1].secure_session_count() == 1 {
            break;
        }
        while let Some(t) = net.nodes[1].poll_transmit() {
            net.nodes[0].receive(&t.data, addr(2), now);
        }
    }
    assert_eq!(net.nodes[1].secure_session_count(), 1);
    assert_eq!(net.nodes[0].secure_session_count(), 0);
    net.run();
    assert_eq!(net.nodes[0].secure_session_count(), 1);
}

// ---- CASE ----

use crate::case::no_shared_trust_roots;
use crate::testing::{AT, node};

const NODE_A: u64 = 0xDEDE_DEDE_0000_000A;
const NODE_B: u64 = 0xDEDE_DEDE_0000_000B;
const NODE_C: u64 = 0xDEDE_DEDE_0000_000C;

/// Nodes 0, 1 and 2 are A, B and C on the example fabric, with fabric
/// indices 1, 2 and 3.
fn case_net() -> Net {
    let mut net = Net::new(3);
    let mut d = Drbg::new(b"case net");
    for (i, (id, cats)) in [
        (NODE_A, vec![0x0001_0001]),
        (NODE_B, vec![]),
        (NODE_C, vec![]),
    ]
    .into_iter()
    .enumerate()
    {
        net.nodes[i].set_fabrics(vec![node(i as u8 + 1, id, &cats, &mut d)]);
        net.nodes[i].set_chain_time(AT);
    }
    net
}

fn start_case(net: &mut Net, from: usize, to: usize, peer: u64) -> ExchangeHandle {
    let now = net.now;
    let fabric = from as u8 + 1;
    net.nodes[from]
        .start_case(
            addr(to as u16 + 1),
            fabric,
            peer,
            MrpParameters::default(),
            now,
        )
        .unwrap()
}

fn case_established(evs: &[SessionEvent]) -> Option<(SessionHandle, bool)> {
    evs.iter().find_map(|e| match e {
        SessionEvent::CaseEstablished {
            session, resumed, ..
        } => Some((*session, *resumed)),
        _ => None,
    })
}

fn case_failed(evs: &[SessionEvent]) -> Option<(Option<(u8, u64)>, EstablishFailure)> {
    evs.iter().find_map(|e| match e {
        SessionEvent::CaseFailed { target, why, .. } => Some((*target, why.clone())),
        _ => None,
    })
}

/// The Secure Channel opcodes of the unsecured messages in the log, with
/// sender and R Flag, leaving out standalone acknowledgements.
fn unsecured_ops(net: &Net) -> Vec<(usize, u8, bool)> {
    net.log
        .iter()
        .filter(|(_, _, d)| FixedHeader::parse(d).unwrap().is_unsecured())
        .filter_map(|(from, _, d)| {
            let (_, ph, _) = unsecured(d);
            (ph.opcode != opcode::MRP_STANDALONE_ACK).then_some((*from, ph.opcode, ph.reliable))
        })
        .collect()
}

// CASE over MRP on an unsecured session, then application data in the new
// session, which carries the peer's identity.
// req: CORE-4.14.2.3-001, CORE-4.14.2.3-002, CORE-4.14.2.3-003, CORE-4.14.2.3-004, CORE-4.14.2.3-005, CORE-4.14.2.3-006, CORE-4.14.2.3-007
// req: CORE-4.14.2.3-009, CORE-4.14.2.3-010, CORE-4.14.2.3-015, CORE-4.14.2.3-040, CORE-4.14.2.3-041, CORE-4.14.2.3-042, CORE-4.14.2.3-045
// req: CORE-4.14.2.3-071, CORE-4.14.2.3-089, CORE-4.14.2.3-090, CORE-4.14.2.3-091, CORE-4.14.2.3-092, CORE-4.14.2.3-117, CORE-4.14.2.3-118, CORE-4.14.2.3-119
// req: CORE-4.14.2.6-013, CORE-4.14.2.6-014, CORE-4.14.2.6-015, CORE-4.13.2-001
#[test]
fn case_over_the_wire() {
    let mut net = case_net();
    start_case(&mut net, 0, 1, NODE_B);
    net.run();
    let (a, ra) = case_established(&net.events(0)).expect("initiator");
    let (b, rb) = case_established(&net.events(1)).expect("responder");
    assert!(!ra && !rb);
    for (from, d) in net.log.iter().map(|(f, _, d)| (*f, d)) {
        if !FixedHeader::parse(d).unwrap().is_unsecured() {
            continue;
        }
        let (h, ph, _) = unsecured(d);
        assert_eq!(
            (h.session_id, h.session_type),
            (0, weft_message::SessionType::Unicast)
        );
        assert_eq!(ph.protocol, ProtocolId::SECURE_CHANNEL);
        if from == 0 {
            assert!(h.source.is_some());
            assert_eq!(h.destination, weft_message::Destination::None);
            assert!(ph.initiator);
        } else {
            assert!(h.source.is_none());
            assert!(matches!(h.destination, weft_message::Destination::Node(_)));
            assert!(!ph.initiator);
        }
    }
    assert_eq!(
        unsecured_ops(&net),
        [
            (0, opcode::CASE_SIGMA1, true),
            (1, opcode::CASE_SIGMA2, true),
            (0, opcode::CASE_SIGMA3, true),
            (1, opcode::STATUS_REPORT, true),
        ]
    );
    let ia = net.nodes[0].session_info(a).unwrap().clone();
    let ib = net.nodes[1].session_info(b).unwrap().clone();
    assert_eq!(ia.establishment, Establishment::Case);
    assert_eq!(
        (ia.fabric_index, ia.local_node_id, ia.peer_node_id),
        (1, NODE_A, NODE_B)
    );
    assert_eq!(
        (ib.fabric_index, ib.local_node_id, ib.peer_node_id),
        (2, NODE_B, NODE_A)
    );
    assert_eq!(ib.peer_cats, vec![0x0001_0001]);
    assert_eq!(
        net.nodes[0].attestation_challenge(a),
        net.nodes[1].attestation_challenge(b)
    );

    net.log.clear();
    send_im(&mut net, 0, a, b"to B");
    send_im(&mut net, 1, b, b"to A");
    net.run();
    let eb = net.events(1);
    let m = im_messages(&eb);
    assert_eq!(m.len(), 1);
    assert_eq!(
        (
            m[0].payload.as_slice(),
            m[0].peer_node_id,
            m[0].fabric_index
        ),
        (&b"to B"[..], NODE_A, 2)
    );
    let ea = net.events(0);
    let m = im_messages(&ea);
    assert_eq!(
        (
            m[0].payload.as_slice(),
            m[0].peer_node_id,
            m[0].fabric_index
        ),
        (&b"to A"[..], NODE_B, 1)
    );
    assert!(
        net.log
            .iter()
            .all(|(_, _, d)| !FixedHeader::parse(d).unwrap().is_unsecured())
    );
}

// The second CASE with the same peer resumes: Sigma1 with resumption,
// Sigma2_Resume, and SigmaFinished from the initiator.
// req: CORE-4.14.2.3-112, CORE-4.14.2.3-113, CORE-4.14.2.3-114, CORE-4.14.2.3-116, CORE-4.14.2.2-001, CORE-4.14.2.3-099
// req: CORE-4.14.2.6-017, CORE-4.14.2.6-018, CORE-4.14.2.6-019
#[test]
fn case_resumes() {
    let mut net = case_net();
    start_case(&mut net, 0, 1, NODE_B);
    net.run();
    let (a0, _) = case_established(&net.events(0)).unwrap();
    case_established(&net.events(1)).unwrap();
    let now = net.now;
    net.nodes[0].close_session(a0, now);
    net.run();
    net.events(0);
    net.events(1);
    net.log.clear();

    start_case(&mut net, 0, 1, NODE_B);
    net.run();
    assert_eq!(
        unsecured_ops(&net),
        [
            (0, opcode::CASE_SIGMA1, true),
            (1, opcode::CASE_SIGMA2_RESUME, true),
            (0, opcode::STATUS_REPORT, true),
        ]
    );
    let (a, ra) = case_established(&net.events(0)).expect("initiator");
    let (b, rb) = case_established(&net.events(1)).expect("responder");
    assert!(ra && rb);
    let ib = net.nodes[1].session_info(b).unwrap();
    assert_eq!(
        (ib.peer_node_id, ib.peer_cats.clone(), ib.resumed),
        (NODE_A, vec![0x0001_0001], true)
    );
    assert!(net.nodes[0].session_info(a).unwrap().resumed);
    assert_eq!(
        net.nodes[0].attestation_challenge(a),
        net.nodes[1].attestation_challenge(b)
    );
    send_im(&mut net, 0, a, b"resumed");
    send_im(&mut net, 1, b, b"both ways");
    net.run();
    assert_eq!(im_messages(&net.events(1))[0].payload, b"resumed");
    assert_eq!(im_messages(&net.events(0))[0].payload, b"both ways");

    // Once B forgets, A's resumption falls back to a full handshake.
    net.nodes[1].forget_resumption(2, NODE_A);
    net.log.clear();
    start_case(&mut net, 0, 1, NODE_B);
    net.run();
    assert_eq!(unsecured_ops(&net)[1].1, opcode::CASE_SIGMA2);
    assert_eq!(case_established(&net.events(0)).map(|e| e.1), Some(false));
}

// req: CORE-4.14.2.3-025
#[test]
fn case_no_shared_trust_roots() {
    let mut net = case_net();
    let ex = start_case(&mut net, 0, 1, NODE_C);
    net.run();
    let evs = net.events(0);
    assert_eq!(
        case_failed(&evs),
        Some((
            Some((1, NODE_C)),
            EstablishFailure::Peer(no_shared_trust_roots())
        ))
    );
    assert!(
        evs.iter()
            .any(|e| matches!(e, SessionEvent::CaseFailed { attempt, .. } if *attempt == ex))
    );
    assert_eq!(
        case_failed(&net.events(1)).map(|f| f.1),
        Some(EstablishFailure::Invalid)
    );
    // Without a fabric there is nothing to start.
    let now = net.now;
    assert_eq!(
        net.nodes[0].start_case(addr(2), 9, NODE_B, MrpParameters::default(), now),
        Err(SendError::NoSession)
    );
}

// The responder validates the initiator's chain at its current time.
// req: CORE-3.5.6-001
#[test]
fn case_checks_chain_time() {
    let mut net = case_net();
    net.nodes[1].set_chain_time(ChainTime::Trusted(u32::MAX - 1));
    start_case(&mut net, 0, 1, NODE_B);
    net.run();
    assert_eq!(
        case_failed(&net.events(1)).map(|f| f.1),
        Some(EstablishFailure::Invalid)
    );
    assert_eq!(
        case_failed(&net.events(0)).map(|f| f.1),
        Some(EstablishFailure::Peer(invalid_parameter()))
    );
}

// A responder at its limit of handshakes in progress lets a new Sigma1
// displace the oldest, which learns of it.
#[test]
fn case_displaces_oldest_handshake() {
    let mut net = case_net();
    net.nodes[1].set_max_pending_case(1);
    // C becomes a member of A's and B's fabric under its own index.
    start_case(&mut net, 0, 1, NODE_B);
    start_case(&mut net, 2, 1, NODE_B);
    net.run();
    let e0 = net.events(0);
    let e2 = net.events(2);
    let e1 = net.events(1);
    assert_eq!(
        case_failed(&e0).map(|f| f.1),
        Some(EstablishFailure::Peer(invalid_parameter()))
    );
    assert!(case_established(&e2).is_some());
    assert_eq!(
        case_failed(&e1).map(|f| f.1),
        Some(EstablishFailure::Displaced)
    );
    assert!(case_established(&e1).is_some());
}

// CASE sessions count toward the limit and the least recently used goes.
// req: CORE-4.11.1.1-001
#[test]
fn case_evicts_least_recently_used() {
    let mut net = case_net();
    net.nodes[1].set_max_secure_sessions(1);
    start_case(&mut net, 0, 1, NODE_B);
    net.run();
    let (b0, _) = case_established(&net.events(1)).unwrap();
    net.events(0);
    start_case(&mut net, 2, 1, NODE_B);
    net.run();
    let e1 = net.events(1);
    assert!(e1.contains(&SessionEvent::SessionClosed {
        session: b0,
        by_peer: false,
        reason: CloseReason::Evicted,
    }));
    assert_eq!(net.nodes[1].secure_session_count(), 1);
    assert!(
        net.events(0)
            .iter()
            .any(|e| matches!(e, SessionEvent::SessionClosed { by_peer: true, .. }))
    );
}

fn fake_session(m: &mut SessionManager, id: u16, fabric_index: u8, at: Instant) -> SessionHandle {
    let h = m
        .layer()
        .add_secure_session(
            SecureSessionConfig {
                establishment: Establishment::Case,
                role: Role::Responder,
                local_session_id: id,
                peer_session_id: 9,
                i2r_key: weft_crypto::SymmetricKey([1; 16]),
                r2i_key: weft_crypto::SymmetricKey([2; 16]),
                local_node_id: 1,
                peer_node_id: 2,
                fabric_index,
                peer_address: addr(9),
                peer_mrp: MrpParameters::default(),
            },
            at,
        )
        .unwrap();
    m.secure.insert(
        h,
        SecureMeta {
            info: SessionInfo {
                establishment: Establishment::Case,
                fabric_index,
                local_node_id: 1,
                peer_node_id: 2,
                peer_cats: Vec::new(),
                resumed: false,
            },
            attestation_challenge: Zeroizing::new([0; 16]),
            peer_validity: None,
        },
    );
    h
}

// Eviction leaves each fabric three CASE sessions while it can.
// req: CORE-4.14.2.8-001
#[test]
fn eviction_keeps_three_per_fabric() {
    let mut m = manager(b"three");
    let t0 = Instant::now();
    let old: Vec<_> = (1..=3).map(|i| fake_session(&mut m, i, 1, t0)).collect();
    let mid: Vec<_> = (4..=7)
        .map(|i| fake_session(&mut m, i, 2, t0 + Duration::from_secs(i.into())))
        .collect();
    let now = t0 + Duration::from_secs(60);
    assert!(m.evict_lru(None, now));
    // Fabric 1's sessions are older, but fabric 2 has four.
    assert!(old.iter().all(|h| m.secure.contains_key(h)));
    assert!(!m.secure.contains_key(&mid[0]));
    // Now both have three: the oldest overall goes.
    assert!(m.evict_lru(None, now));
    assert!(!m.secure.contains_key(&old[0]));
}

// Unknown context tags in Sigma2, Sigma3 and Sigma2_Resume are ignored.
// req: CORE-4.14.2.3-044, CORE-4.14.2.3-070, CORE-4.14.2.3-103
#[test]
fn case_unknown_tags_ignored() {
    use crate::case::{CaseInitiator, CaseResponder, sigma_finished};
    use weft_tlv::{Element, Tag, Value};
    let extra = |buf: &[u8]| {
        let mut el = Element::decode(buf).unwrap();
        let Value::Structure(m) = &mut el.value else {
            panic!()
        };
        m.push(Element {
            tag: Tag::Context(30),
            value: Value::Utf8("later".into()),
        });
        el.encode().unwrap()
    };
    let mut d = Drbg::new(b"tags");
    let a = node(1, NODE_A, &[], &mut d);
    let b = node(2, NODE_B, &[], &mut d);
    let fabrics = std::slice::from_ref(&b);
    let p = SessionParameters::local();
    // Sigma3 with a tag more: the responder takes it (the transcript is
    // the initiator's own Sigma3, so only the session keys differ).
    let (mut i, msg1) = CaseInitiator::start(&a, NODE_B, 1, None, &p, &mut d);
    let (r, reply) = CaseResponder::on_sigma1(&msg1, 2, fabrics, |_| None, &p, &mut d)
        .ok()
        .unwrap();
    let msg3 = i.on_sigma2(&reply.payload, AT, &mut d).ok().unwrap();
    assert!(r.on_sigma3(&extra(&msg3), AT).is_ok());
    // Sigma2 with a tag more: the initiator takes it. (Its transcript then
    // differs from the responder's, so only the initiator is checked.)
    let (mut i, msg1) = CaseInitiator::start(&a, NODE_B, 1, None, &p, &mut d);
    let (_, reply) = CaseResponder::on_sigma1(&msg1, 2, fabrics, |_| None, &p, &mut d)
        .ok()
        .unwrap();
    assert!(i.on_sigma2(&extra(&reply.payload), AT, &mut d).is_ok());
    let ie = i.on_finished(&sigma_finished()).ok().unwrap();
    // Sigma2_Resume with a tag more.
    let state = ie.resumption.clone();
    let (i, msg1) = CaseInitiator::start(&a, NODE_B, 3, Some(state.clone()), &p, &mut d);
    let at_b = crate::case::ResumptionState {
        fabric_index: 2,
        peer_node_id: NODE_A,
        ..state
    };
    let (_, reply) = CaseResponder::on_sigma1(&msg1, 4, fabrics, |_| Some(at_b), &p, &mut d)
        .ok()
        .unwrap();
    assert_eq!(reply.opcode, opcode::CASE_SIGMA2_RESUME);
    assert!(i.on_sigma2_resume(&extra(&reply.payload)).is_ok());
}

// A SigmaFinished out of order is ignored: the handshake carries on.
// req: CORE-4.14.2.3-120
#[test]
fn case_early_sigma_finished_ignored() {
    let mut net = case_net();
    start_case(&mut net, 0, 1, NODE_B);
    // Deliver Sigma1 only; B now waits for Sigma3.
    let t = net.nodes[0].poll_transmit().unwrap();
    let now = net.now;
    net.nodes[1].receive(&t.data, addr(1), now);
    let (&ex, c) = net.nodes[1].cases.iter().next().unwrap();
    let session = c.unsecured;
    net.nodes[1].on_message(
        Received {
            exchange: ex,
            new_exchange: false,
            session,
            fabric_index: 0,
            peer_node_id: 0,
            protocol: ProtocolId::SECURE_CHANNEL,
            opcode: opcode::STATUS_REPORT,
            payload: crate::case::sigma_finished().encode(),
            from: addr(1),
        },
        now,
    );
    assert!(case_failed(&net.events(1)).is_none());
    assert_eq!(net.nodes[1].cases.len(), 1);
    // The handshake completes.
    net.run();
    assert!(case_established(&net.events(0)).is_some());
    assert!(case_established(&net.events(1)).is_some());
}
