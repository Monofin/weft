use std::time::Duration;

use super::*;
use crate::status::opcode;

const IM: ProtocolId = ProtocolId::INTERACTION_MODEL;

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([0xfe80, 0, 0, 0, 0, 0, 0, port], port))
}

fn layer(tag: &[u8]) -> MessageLayer {
    let mut l = MessageLayer::new(Drbg::instantiate(&[7; 32], tag, b"test"));
    l.register_protocol(IM);
    l
}

fn cfg(
    role: Role,
    local: u16,
    peer: u16,
    peer_addr: SocketAddr,
    establishment: Establishment,
) -> SecureSessionConfig {
    SecureSessionConfig {
        establishment,
        role,
        local_session_id: local,
        peer_session_id: peer,
        i2r_key: SymmetricKey([1; 16]),
        r2i_key: SymmetricKey([2; 16]),
        local_node_id: if role == Role::Initiator {
            0x1111
        } else {
            0x2222
        },
        peer_node_id: if role == Role::Initiator {
            0x2222
        } else {
            0x1111
        },
        fabric_index: 3,
        peer_address: peer_addr,
        peer_mrp: MrpParameters::default(),
    }
}

/// A (initiator) and B (responder) with a CASE session between them.
fn pair(now: Instant) -> (MessageLayer, SessionHandle, MessageLayer, SessionHandle) {
    let mut a = layer(b"a");
    let mut b = layer(b"b");
    let sa = a
        .add_secure_session(
            cfg(Role::Initiator, 10, 20, addr(2), Establishment::Case),
            now,
        )
        .unwrap();
    let sb = b
        .add_secure_session(
            cfg(Role::Responder, 20, 10, addr(1), Establishment::Case),
            now,
        )
        .unwrap();
    (a, sa, b, sb)
}

fn drain(l: &mut MessageLayer) -> Vec<Transmit> {
    std::iter::from_fn(|| l.poll_transmit()).collect()
}

fn events(l: &mut MessageLayer) -> Vec<Event> {
    std::iter::from_fn(|| l.poll_event()).collect()
}

fn deliver(to: &mut MessageLayer, from_port: u16, ts: &[Transmit], now: Instant) {
    for t in ts {
        to.receive(&t.data, addr(from_port), now);
    }
}

/// The protocol header of a datagram, decrypting with whichever test key
/// and nonce source fit.
fn payload_header(t: &Transmit) -> PayloadHeader {
    for key in [SymmetricKey([1; 16]), SymmetricKey([2; 16])] {
        for src in [0x1111, 0x2222, 0] {
            if let Ok(o) = open(&t.data, &key, NonceSource::Node(src)) {
                return PayloadHeader::decode(&o.payload).unwrap().0;
            }
        }
    }
    let (_, at) = MessageHeader::decode(&t.data).unwrap();
    PayloadHeader::decode(&t.data[at..]).unwrap().0
}

fn msg(payload: &[u8], reliable: bool) -> Outgoing<'_> {
    Outgoing {
        protocol: IM,
        opcode: 0x02,
        payload,
        reliable,
    }
}

// req: CORE-2.5.1-002, CORE-2.5.5.1-001, CORE-4.7.1-001, CORE-4.7.2-001, CORE-4.8.2-001, CORE-4.8.2-003, CORE-4.8.2-004, CORE-4.8.2-005, CORE-4.8.3-002, CORE-4.10-001, CORE-4.10-002, CORE-4.10.4-001, CORE-4.10.4-002, CORE-4.10.4-003, CORE-4.10.4-004, CORE-4.10.4-005, CORE-4.10.4-006, CORE-4.10.5.2-003, CORE-4.10.5.2-004, CORE-4.10.5.2-005, CORE-4.10.5.2-006
#[test]
fn request_response_with_piggybacked_ack() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, sb) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"read", true), t0).unwrap();
    let out = drain(&mut a);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].to, addr(2));
    // Secure unicast: Session ID is the peer's, no source or destination.
    let (h, _) = MessageHeader::decode(&out[0].data).unwrap();
    assert_eq!(h.session_id, 20);
    assert_eq!((h.source, h.destination), (None, Destination::None));
    let ph = payload_header(&out[0]);
    assert!(ph.initiator && ph.reliable && ph.ack.is_none());

    deliver(&mut b, 1, &out, t0);
    let ev = events(&mut b);
    let Event::Message(r) = &ev[0] else {
        panic!("{ev:?}")
    };
    assert!(r.new_exchange);
    assert_eq!(r.session, sb);
    assert_eq!(r.fabric_index, 3);
    assert_eq!(r.peer_node_id, 0x1111);
    assert_eq!(r.payload, b"read");
    assert_eq!(b.exchange_session(r.exchange), Some(sb));

    // B answers on the same exchange: I clear, same Exchange ID, the ack
    // piggybacked.
    let xb = r.exchange;
    b.send(xb, msg(b"data", true), t0).unwrap();
    let back = drain(&mut b);
    let ph_b = payload_header(&back[0]);
    assert!(!ph_b.initiator);
    assert_eq!(ph_b.exchange_id, ph.exchange_id);
    assert_eq!(ph_b.ack, Some(h.counter));

    deliver(&mut a, 2, &back, t0);
    let ev = events(&mut a);
    assert_eq!(
        ev[0],
        Event::Acknowledged {
            exchange: xa,
            session: sa,
            transmissions: 1,
            elapsed: Duration::ZERO,
        }
    );
    let Event::Message(r) = &ev[1] else {
        panic!("{ev:?}")
    };
    assert!(!r.new_exchange);
    assert_eq!(r.exchange, xa);

    // Closing A's exchange flushes its pending ack as a standalone ack.
    a.close_exchange(xa, t0);
    assert!(!a.exchange_exists(xa));
    let flush = drain(&mut a);
    assert_eq!(flush.len(), 1);
    let ph = payload_header(&flush[0]);
    assert_eq!(
        (ph.protocol, ph.opcode),
        (ProtocolId::SECURE_CHANNEL, opcode::MRP_STANDALONE_ACK)
    );
    deliver(&mut b, 1, &flush, t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Acknowledged {
            exchange: xb,
            session: sb,
            transmissions: 1,
            elapsed: Duration::ZERO,
        }]
    );
    assert_eq!(b.poll_timeout(), None, "nothing pending on either side");
}

// req: CORE-4.12.1-001, CORE-4.12.1-002, CORE-4.12.1-003, CORE-4.12.1-004, CORE-4.12.2.2-001, CORE-4.12.2.2-002, CORE-4.12.5.2-001, CORE-4.12.5.2-003, CORE-4.12.5.2-005, CORE-4.12.5.2-006, CORE-4.12.6.2-001, CORE-4.12.6.2-002, CORE-4.12.7.1-001, CORE-4.12.7.1-002, CORE-4.12.7.1-003, CORE-4.12.7.1-004, CORE-4.12.7.1-005, CORE-4.12.7.1-006
#[test]
fn standalone_ack_after_timeout() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", true), t0).unwrap();
    let out = drain(&mut a);
    let counter = MessageHeader::decode(&out[0].data).unwrap().0.counter;
    deliver(&mut b, 1, &out, t0);
    let Event::Message(r) = events(&mut b).remove(0) else {
        panic!()
    };
    assert_eq!(b.poll_timeout(), Some(t0 + MRP_STANDALONE_ACK_TIMEOUT));
    b.handle_timeout(t0 + Duration::from_millis(199));
    assert!(drain(&mut b).is_empty());
    b.handle_timeout(t0 + MRP_STANDALONE_ACK_TIMEOUT);
    let ack = drain(&mut b);
    assert_eq!(ack.len(), 1);
    let ph = payload_header(&ack[0]);
    assert_eq!(ph.ack, Some(counter));
    assert!(!ph.reliable);
    assert_eq!(
        (ph.protocol, ph.opcode),
        (ProtocolId::SECURE_CHANNEL, opcode::MRP_STANDALONE_ACK)
    );
    let o = open(
        &ack[0].data,
        &SymmetricKey([2; 16]),
        NonceSource::Node(0x2222),
    )
    .unwrap();
    assert_eq!(
        PayloadHeader::decode(&o.payload).unwrap().1,
        o.payload.len(),
        "empty application payload"
    );
    assert_eq!(b.poll_timeout(), None, "the timer does not run again");
    // The entry stays: the next message on the exchange still carries the ack.
    b.send(r.exchange, msg(b"late", false), t0 + Duration::from_secs(1))
        .unwrap();
    let late = drain(&mut b);
    assert_eq!(payload_header(&late[0]).ack, Some(counter));
    deliver(&mut a, 2, &ack, t0);
    assert!(
        events(&mut a)
            .iter()
            .any(|e| matches!(e, Event::Acknowledged { exchange, .. } if *exchange == xa))
    );
}

// req: CORE-4.12.2.1-001, CORE-4.12.2.1-002, CORE-4.12.2.1-006, CORE-4.12.2.1-007, CORE-4.12.5.1-001, CORE-4.12.5.1-004, CORE-4.12.5.1-005, CORE-4.12.5.1-006, CORE-4.12.4-001
#[test]
fn retransmits_then_gives_up() {
    let t0 = Instant::now();
    let (mut a, sa, _, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", true), t0).unwrap();
    let first = drain(&mut a);
    let mut now = t0;
    let mut sent = vec![first[0].clone()];
    let mut gaps = Vec::new();
    while let Some(t) = a.poll_timeout() {
        gaps.push(t - now);
        now = t;
        a.handle_timeout(now);
        sent.extend(drain(&mut a));
    }
    assert_eq!(sent.len(), MRP_MAX_TRANSMISSIONS as usize);
    assert!(
        sent.iter().all(|t| t.data == first[0].data),
        "retransmissions are byte-identical"
    );
    // The session was created at t0, so the peer counts as active
    // (within SESSION_ACTIVE_THRESHOLD): i = 1.1 * 300 ms.
    let bounds = [
        (330, 413),
        (330, 413),
        (528, 660),
        (844, 1057),
        (1351, 1690),
    ];
    for (g, (lo, hi)) in gaps.iter().zip(bounds) {
        let ms = g.as_millis();
        assert!((lo..=hi).contains(&ms), "gap {ms} ms not in {lo}..={hi}");
    }
    let ev = events(&mut a);
    assert!(ev.contains(&Event::PeerUnresponsive { session: sa }));
    assert_eq!(
        ev.last(),
        Some(&Event::DeliveryFailed {
            exchange: xa,
            session: sa,
        })
    );
}

// An acknowledgement after retransmissions reports how many times the
// message went out and how long from the first to the acknowledgement.
// req: CORE-4.12.5.2-001
#[test]
fn acknowledged_after_retransmission_reports_the_count() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", true), t0).unwrap();
    drain(&mut a);
    let t1 = a.poll_timeout().unwrap();
    a.handle_timeout(t1);
    let again = drain(&mut a);
    assert_eq!(again.len(), 1);
    deliver(&mut b, 1, &again, t1);
    let Event::Message(r) = events(&mut b).remove(0) else {
        panic!()
    };
    b.send(r.exchange, msg(b"y", false), t1).unwrap();
    let back = drain(&mut b);
    let t2 = t1 + Duration::from_millis(40);
    deliver(&mut a, 2, &back, t2);
    let ev = events(&mut a);
    assert!(
        ev.contains(&Event::Acknowledged {
            exchange: xa,
            session: sa,
            transmissions: 2,
            elapsed: t2 - t0,
        }),
        "{ev:?}"
    );
}

#[test]
fn idle_peer_uses_idle_interval() {
    let t0 = Instant::now();
    let (mut a, sa, _, _) = pair(t0);
    let later = t0 + Duration::from_secs(5); // past the 4 s active threshold
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", true), later).unwrap();
    let gap = a.poll_timeout().unwrap() - later;
    assert!((550..=688).contains(&gap.as_millis()), "{gap:?}");
}

// req: CORE-4.6.5-001, CORE-4.12.2.2-003, CORE-4.12.2.2-004, CORE-4.12.2.2-005, CORE-4.12.2.2-006
#[test]
fn duplicate_is_acked_not_delivered() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", true), t0).unwrap();
    let out = drain(&mut a);
    deliver(&mut b, 1, &out, t0);
    assert!(matches!(events(&mut b)[0], Event::Message(_)));
    deliver(&mut b, 1, &out, t0);
    let ev = events(&mut b);
    assert_eq!(
        ev,
        vec![Event::Dropped {
            reason: DropReason::Duplicate,
            from: addr(1)
        }]
    );
    let acks = drain(&mut b);
    assert_eq!(
        acks.len(),
        1,
        "an immediate standalone ack for the duplicate"
    );
    let counter = MessageHeader::decode(&out[0].data).unwrap().0.counter;
    assert_eq!(payload_header(&acks[0]).ack, Some(counter));
}

// req: CORE-4.12.5.2-004, CORE-4.12.3-001, CORE-4.12.5.1-002, CORE-4.12.5.1-003
#[test]
fn second_reliable_message_flushes_first_ack() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"1", true), t0).unwrap();
    let m1 = drain(&mut a);
    deliver(&mut b, 1, &m1, t0);
    let c1 = MessageHeader::decode(&m1[0].data).unwrap().0.counter;
    let xb = match events(&mut b).remove(0) {
        Event::Message(r) => r.exchange,
        e => panic!("{e:?}"),
    };
    // A's copy of m1 is acknowledged by some other route; it sends again
    // before B's acknowledgement timer fires.
    let mut a2 = a;
    a2.exchanges.get_mut(&xa).unwrap().retransmission = None;
    a2.send(xa, msg(b"2", true), t0).unwrap();
    let m2 = drain(&mut a2);
    deliver(&mut b, 1, &m2, t0);
    let flushed = drain(&mut b);
    assert_eq!(flushed.len(), 1);
    assert_eq!(
        payload_header(&flushed[0]).ack,
        Some(c1),
        "the earlier pending ack goes at once"
    );
    let c2 = MessageHeader::decode(&m2[0].data).unwrap().0.counter;
    b.send(xb, msg(b"r", false), t0).unwrap();
    assert_eq!(
        payload_header(&drain(&mut b)[0]).ack,
        Some(c2),
        "the table now holds the second"
    );
}

// req: CORE-4.10-003, CORE-4.10.2-004
#[test]
fn exchange_flow_control_and_limit() {
    let t0 = Instant::now();
    let (mut a, sa, _, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"1", true), t0).unwrap();
    assert_eq!(
        a.send(xa, msg(b"2", true), t0),
        Err(SendError::ReliablePending)
    );
    assert_eq!(
        a.send(xa, msg(b"2", false), t0),
        Err(SendError::ReliablePending)
    );
    for _ in 1..MAX_INITIATOR_EXCHANGES_PER_SESSION {
        a.new_exchange(sa).unwrap();
    }
    assert_eq!(a.new_exchange(sa), Err(SendError::TooManyExchanges));
}

// req: CORE-4.10.2-001, CORE-4.10.2-002, CORE-4.10.2-003
#[test]
fn exchange_ids_increment_from_random_start() {
    let t0 = Instant::now();
    let (mut a, sa, _, _) = pair(t0);
    let (mut c, sc, _, _) = {
        let mut c = MessageLayer::new(Drbg::instantiate(&[9; 32], b"c", b"other"));
        c.register_protocol(IM);
        let s = c
            .add_secure_session(
                cfg(Role::Initiator, 10, 20, addr(2), Establishment::Case),
                t0,
            )
            .unwrap();
        (c, s, (), ())
    };
    let ids: Vec<u16> = (0..3)
        .map(|_| {
            let x = a.new_exchange(sa).unwrap();
            a.exchanges[&x].id
        })
        .collect();
    assert_eq!(ids[1], ids[0].wrapping_add(1));
    assert_eq!(ids[2], ids[0].wrapping_add(2));
    let other = c.new_exchange(sc).unwrap();
    assert_ne!(
        c.exchanges[&other].id, ids[0],
        "different DRBG, different start"
    );
}

// req: CORE-4.10.3.1-001, CORE-4.10.5.2-001, CORE-4.10.5.2-002, CORE-4.12.5.2-002
#[test]
fn unregistered_protocol_dropped_but_acked() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    let other = ProtocolId {
        vendor: 0xFFF1,
        id: 9,
    };
    a.send(
        xa,
        Outgoing {
            protocol: other,
            opcode: 1,
            payload: b"?",
            reliable: true,
        },
        t0,
    )
    .unwrap();
    deliver(&mut b, 1, &drain(&mut a), t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Dropped {
            reason: DropReason::Unsolicited,
            from: addr(1)
        }]
    );
    assert_eq!(drain(&mut b).len(), 1, "immediate standalone ack");
    assert!(b.exchanges.is_empty(), "the ephemeral exchange is closed");
    // Unreliable: nothing at all.
    a.exchanges.get_mut(&xa).unwrap().retransmission = None;
    a.send(
        xa,
        Outgoing {
            protocol: other,
            opcode: 1,
            payload: b"?",
            reliable: false,
        },
        t0,
    )
    .unwrap();
    deliver(&mut b, 1, &drain(&mut a), t0);
    assert!(drain(&mut b).is_empty());
}

// req: CORE-4.7.2-007, CORE-4.8.2-002, CORE-4.8.3-001, CORE-4.8.3-003, CORE-4.8.3-008, CORE-4.8.3-009
#[test]
fn unknown_session_or_bad_mic() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, sb) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", false), t0).unwrap();
    let out = drain(&mut a);
    let mut bad = out[0].data.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    b.receive(&bad, addr(1), t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Dropped {
            reason: DropReason::SecurityFailed,
            from: addr(1)
        }]
    );
    b.remove_session(sb);
    b.receive(&out[0].data, addr(1), t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Dropped {
            reason: DropReason::SecurityFailed,
            from: addr(1)
        }]
    );
    assert_eq!(
        a.send(ExchangeHandle(999), msg(b"x", false), t0),
        Err(SendError::NoExchange)
    );
}

// The size check runs before encryption, so the AEAD cannot fail on an
// over-long payload.
// req: CORE-4.4.4-001, CORE-4.4.4-002, CORE-4.4.4-003, CORE-4.8.2-010
#[test]
fn udp_size_limit() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    // 8 header + 6 protocol header + payload + 16 MIC
    let fits = vec![0u8; MAX_UDP_MESSAGE_SIZE - 8 - 6 - 16];
    a.send(xa, msg(&fits, false), t0).unwrap();
    assert_eq!(drain(&mut a)[0].data.len(), MAX_UDP_MESSAGE_SIZE);
    let big = vec![0u8; fits.len() + 1];
    assert_eq!(a.send(xa, msg(&big, false), t0), Err(SendError::TooLarge));
    b.receive(&vec![0u8; 1233], addr(1), t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Dropped {
            reason: DropReason::TooLarge,
            from: addr(1)
        }]
    );
    let v4 = SocketAddr::from(([192, 0, 2, 1], 5540));
    assert_eq!(max_received_size(&v4), 1252);
}

// req: CORE-4.6.2-001, CORE-4.6.2-002, CORE-4.6.2-004, CORE-4.6.2-005, CORE-4.6.6-002, CORE-4.6.6-005, CORE-13.6.1-006
#[test]
fn counter_wrap_expires_key() {
    let t0 = Instant::now();
    let (mut a, sa, _, _) = pair(t0);
    if let SessionKind::Secure(s) = &mut a.sessions.get_mut(&sa).unwrap().kind {
        s.counter = OutgoingCounter::starting_at(u32::MAX);
    }
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"last", false), t0).unwrap();
    assert_eq!(
        MessageHeader::decode(&drain(&mut a)[0].data)
            .unwrap()
            .0
            .counter,
        0
    );
    assert_eq!(
        events(&mut a),
        vec![Event::SessionKeyExpired { session: sa }]
    );
    assert_eq!(
        a.send(xa, msg(b"more", false), t0),
        Err(SendError::KeyExpired)
    );
    // Removing the session removes its state and exchanges.
    a.remove_session(sa);
    assert!(!a.exchange_exists(xa));
    assert_eq!(a.secure_session(10), None);
}

// req: CORE-4.4.1.3-008, CORE-4.6.6-001
// req: CORE-4.13.2.1-001, CORE-4.13.2.1-002, CORE-4.13.2.1-003, CORE-4.13.2.1-004, CORE-4.13.2.1-005
#[test]
fn unsecured_session_round_trip() {
    let t0 = Instant::now();
    let mut a = layer(b"a");
    let mut b = layer(b"b");
    a.register_protocol(ProtocolId::SECURE_CHANNEL);
    b.register_protocol(ProtocolId::SECURE_CHANNEL);
    let sa = a.open_unsecured_session(addr(2), MrpParameters::default(), t0);
    let xa = a.new_exchange(sa).unwrap();
    let req = Outgoing {
        protocol: ProtocolId::SECURE_CHANNEL,
        opcode: opcode::PBKDF_PARAM_REQUEST,
        payload: b"req",
        reliable: true,
    };
    a.send(xa, req, t0).unwrap();
    let out = drain(&mut a);
    // From the initiator: S = 1 with the ephemeral ID, DSIZ = 0, Session ID 0, no MIC.
    let (h, at) = MessageHeader::decode(&out[0].data).unwrap();
    assert!(h.is_unsecured());
    let eph = h.source.expect("S flag");
    assert!(crate::ids::is_operational_node_id(eph));
    assert_eq!(h.destination, Destination::None);
    let (ph, pat) = PayloadHeader::decode(&out[0].data[at..]).unwrap();
    assert_eq!(
        &out[0].data[at + pat..],
        b"req",
        "no MIC on the unsecured session"
    );
    assert!(ph.reliable);
    deliver(&mut b, 1, &out, t0);
    let Event::Message(r) = events(&mut b).remove(0) else {
        panic!()
    };
    assert_eq!(r.fabric_index, 0);
    let rsp = Outgoing {
        protocol: ProtocolId::SECURE_CHANNEL,
        opcode: opcode::PBKDF_PARAM_RESPONSE,
        payload: b"rsp",
        reliable: true,
    };
    b.send(r.exchange, rsp, t0).unwrap();
    let back = drain(&mut b);
    // From the responder: S = 0, DSIZ = 1 with the ephemeral ID.
    let (h, _) = MessageHeader::decode(&back[0].data).unwrap();
    assert_eq!((h.source, h.destination), (None, Destination::Node(eph)));
    deliver(&mut a, 2, &back, t0);
    let ev = events(&mut a);
    assert!(matches!(
        ev[0],
        Event::Acknowledged { exchange, transmissions: 1, .. } if exchange == xa
    ));
    assert!(matches!(&ev[1], Event::Message(m) if m.exchange == xa && m.payload == b"rsp"));
    // A duplicate unencrypted message is acked too.
    deliver(&mut b, 1, &out, t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Dropped {
            reason: DropReason::Duplicate,
            from: addr(1)
        }]
    );
    assert_eq!(drain(&mut b).len(), 1);
    // An unencrypted message with neither a match nor a source is discarded.
    let stray = MessageHeader {
        session_id: 0,
        session_type: SessionType::Unicast,
        privacy: false,
        control: false,
        counter: 5,
        source: None,
        destination: Destination::Node(12345),
    };
    let mut buf = Vec::new();
    stray.encode(&mut buf);
    buf.extend_from_slice(&[0x05, 0x20, 0, 0, 0, 0]);
    b.receive(&buf, addr(9), t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Dropped {
            reason: DropReason::NoUnsecuredSession,
            from: addr(9)
        }]
    );
}

#[test]
fn pase_nonce_uses_unspecified_node_id() {
    let t0 = Instant::now();
    let mut a = layer(b"a");
    let mut b = layer(b"b");
    let mut ca = cfg(Role::Initiator, 10, 20, addr(2), Establishment::Pase);
    let mut cb = cfg(Role::Responder, 20, 10, addr(1), Establishment::Pase);
    (
        ca.peer_node_id,
        cb.peer_node_id,
        ca.fabric_index,
        cb.fabric_index,
    ) = (0, 0, 0, 0);
    let sa = a.add_secure_session(ca, t0).unwrap();
    b.add_secure_session(cb, t0).unwrap();
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", false), t0).unwrap();
    let out = drain(&mut a);
    assert!(open(&out[0].data, &SymmetricKey([1; 16]), NonceSource::Node(0)).is_ok());
    deliver(&mut b, 1, &out, t0);
    assert!(
        matches!(&events(&mut b)[0], Event::Message(m) if m.fabric_index == 0 && m.peer_node_id == 0)
    );
}

// req: CORE-4.10.5.3-001
#[test]
fn close_waits_for_retransmission() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let xa = a.new_exchange(sa).unwrap();
    a.send(xa, msg(b"x", true), t0).unwrap();
    let out = drain(&mut a);
    a.close_exchange(xa, t0);
    assert!(
        a.exchange_exists(xa),
        "open until the reliable message is acknowledged"
    );
    assert_eq!(a.send(xa, msg(b"y", false), t0), Err(SendError::Closing));
    deliver(&mut b, 1, &out, t0);
    b.handle_timeout(t0 + MRP_STANDALONE_ACK_TIMEOUT);
    deliver(&mut a, 2, &drain(&mut b), t0);
    assert!(!a.exchange_exists(xa));
}

// Each session keeps its own counters and reception state, tied to its
// keys and peer: the same counter values on two sessions are both new.
// req: CORE-4.6.5.4-001, CORE-4.6.5.4-002, CORE-4.6.5.4-003, CORE-4.6.5.4-004, CORE-4.6.5.4-005
#[test]
fn reception_state_per_session() {
    let t0 = Instant::now();
    let (mut a, sa, mut b, _) = pair(t0);
    let sa2 = a
        .add_secure_session(
            cfg(Role::Initiator, 11, 21, addr(2), Establishment::Case),
            t0,
        )
        .unwrap();
    b.add_secure_session(
        cfg(Role::Responder, 21, 11, addr(1), Establishment::Case),
        t0,
    )
    .unwrap();
    for s in [sa, sa2] {
        if let SessionKind::Secure(sec) = &mut a.sessions.get_mut(&s).unwrap().kind {
            sec.counter = OutgoingCounter::starting_at(1000);
        }
    }
    for s in [sa, sa2] {
        let x = a.new_exchange(s).unwrap();
        a.send(x, msg(b"same counter", false), t0).unwrap();
    }
    let out = drain(&mut a);
    assert_eq!(MessageHeader::decode(&out[0].data).unwrap().0.counter, 1001);
    assert_eq!(MessageHeader::decode(&out[1].data).unwrap().0.counter, 1001);
    deliver(&mut b, 1, &out, t0);
    assert_eq!(
        events(&mut b)
            .iter()
            .filter(|e| matches!(e, Event::Message(_)))
            .count(),
        2
    );
}

// req: CORE-4.7.2-002
#[test]
fn invalid_message_reported() {
    let t0 = Instant::now();
    let (_, _, mut b, _) = pair(t0);
    b.receive(&[0x10, 0x14, 0, 0, 1, 0, 0, 0], addr(1), t0);
    assert_eq!(
        events(&mut b),
        vec![Event::Dropped {
            reason: DropReason::Invalid(FrameError::UnsupportedVersion),
            from: addr(1)
        }]
    );
    assert!(drain(&mut b).is_empty(), "no acknowledgement");
}

// Parameters learnt from operational discovery replace the defaults.
// req: CORE-4.12.2.1-003, CORE-4.12.2.1-010, CORE-4.12.2.1-012
#[test]
fn discovered_mrp_parameters_apply() {
    let t0 = Instant::now();
    let (mut a, sa, _, _) = pair(t0);
    a.set_peer_mrp(
        sa,
        MrpParameters {
            idle_interval: Duration::from_millis(2000),
            active_interval: Duration::from_millis(1000),
            active_threshold: Duration::from_millis(4000),
        },
    );
    let x = a.new_exchange(sa).unwrap();
    a.send(x, msg(b"x", true), t0).unwrap();
    let gap = a.poll_timeout().unwrap() - t0;
    assert!((1100..=1375).contains(&gap.as_millis()), "{gap:?}");
}

fn gkey(fabric: u8, set: u16, epoch: u8, groups: &[u16]) -> GroupKey {
    GroupKey::derive(fabric, set, &[epoch; 16], &[9; 8], groups.to_vec())
}

fn group_events(l: &mut MessageLayer) -> Vec<Event> {
    events(l)
}

// A group message goes out with the Group Session ID, only the P flag,
// the sender's Node ID and the Group ID; a member with the key gets it with
// its Groupcast Session Context. Counters are trusted first, then checked;
// a peer the table has no room for is dropped.
// req: CORE-4.6.6-003, CORE-4.16.1-001, CORE-4.16.1-002, CORE-4.16.1-003, CORE-4.16.2-001, CORE-4.16.2-003, CORE-4.16.2-004, CORE-4.16.2-005, CORE-4.16.3-002, CORE-4.17.3.6-001
#[test]
fn group_messages_are_sent_and_received() {
    let t0 = Instant::now();
    let mut a = layer(b"a");
    let mut b = layer(b"b");
    let k = gkey(1, 0x0101, 5, &[0x0007]);
    b.set_group_keys(vec![k.clone()]);
    a.send_group(&k, 0x1111, 0x0007, 500, msg(b"on", false), addr(99))
        .unwrap();
    let out = drain(&mut a);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].to, addr(99));
    let fixed = FixedHeader::parse(&out[0].data).unwrap();
    assert_eq!(fixed.session_type(), SessionType::Group);
    assert_eq!(fixed.session_id, k.session_id);
    assert!(fixed.privacy());
    assert_eq!(fixed.security_flags & 0xE0, 0x80, "only P");
    let o = open(&out[0].data, &k.key, NonceSource::Header).unwrap();
    assert_eq!(o.header.source, Some(0x1111));
    assert_eq!(o.header.destination, Destination::Group(7));
    deliver(&mut b, 1, &out, t0);
    let ev = group_events(&mut b);
    let [Event::GroupMessage(g)] = &ev[..] else {
        panic!("{ev:?}")
    };
    assert_eq!(
        (g.fabric_index, g.group_id, g.source_node_id, g.key_set_id),
        (1, 7, 0x1111, 0x0101)
    );
    assert_eq!(g.group_session_id, k.session_id);
    assert_eq!(g.from, addr(1));
    assert_eq!(g.payload, b"on");
    // The same counter again: a duplicate.
    deliver(&mut b, 1, &out, t0);
    assert!(matches!(
        &group_events(&mut b)[..],
        [
            Event::Dropped {
                reason: DropReason::Duplicate,
                ..
            },
            Event::GroupDropped(GroupDropped {
                reason: GroupDropReason::MessageReplay,
                group: Some((1, 7)),
                to: None,
                ..
            })
        ]
    ));
    // Records stay and the table is bounded per fabric.
    b.set_group_peer_limits(PeerLimits {
        data_per_fabric: 1,
        control_per_fabric: 2,
    });
    a.send_group(&k, 0x2222, 0x0007, 9, msg(b"x", false), addr(99))
        .unwrap();
    a.send_group(&k, 0x1111, 0x0007, 501, msg(b"y", false), addr(99))
        .unwrap();
    deliver(&mut b, 1, &drain(&mut a), t0);
    let ev = group_events(&mut b);
    assert!(matches!(
        &ev[0],
        Event::Dropped {
            reason: DropReason::UntrackedPeer,
            ..
        }
    ));
    assert!(matches!(
        &ev[1],
        Event::GroupDropped(GroupDropped {
            reason: GroupDropReason::GeneralError,
            ..
        })
    ));
    assert!(matches!(&ev[2], Event::GroupMessage(g) if g.payload == b"y"));
    // No key for the group: nothing is sent.
    assert_eq!(
        a.send_group(&k, 0x1111, 0x0008, 502, msg(b"z", false), addr(99)),
        Err(SendError::NoGroupKey)
    );
}

// Keys sharing a Group Session ID are all tried; one that authenticates a
// message for a group it is not mapped to does not count, and the first
// that passes ends the search.
// req: CORE-4.17.3.6-002, CORE-4.17.3.6-003, CORE-4.17.3.6-004, CORE-4.17.3.6-005, CORE-4.9.4-006, CORE-4.17.3.1-002
#[test]
fn every_candidate_key_is_tried() {
    let t0 = Instant::now();
    let mut a = layer(b"a");
    let mut b = layer(b"b");
    let real = gkey(2, 3, 1, &[0x0010]);
    // A key set on another fabric with the same key but not mapped to the
    // group: same session ID, authenticates, wrong group.
    let mut unmapped = real.clone();
    unmapped.fabric_index = 1;
    unmapped.groups = vec![0x0011];
    // A different key forced onto the same session ID.
    let mut other = gkey(1, 4, 2, &[0x0010]);
    other.session_id = real.session_id;
    b.set_group_keys(vec![other, unmapped, real.clone()]);
    a.send_group(&real, 0x3333, 0x0010, 1, msg(b"hi", false), addr(99))
        .unwrap();
    deliver(&mut b, 1, &drain(&mut a), t0);
    let ev = group_events(&mut b);
    assert!(
        matches!(&ev[..], [Event::GroupMessage(g)] if g.fabric_index == 2 && g.key_set_id == 3),
        "{ev:?}"
    );
    // With only the wrong candidates: security fails.
    let mut wrong = gkey(1, 4, 2, &[0x0010]);
    wrong.session_id = real.session_id;
    b.set_group_keys(vec![wrong]);
    a.send_group(&real, 0x3333, 0x0010, 2, msg(b"hi", false), addr(99))
        .unwrap();
    deliver(&mut b, 1, &drain(&mut a), t0);
    assert!(matches!(
        &group_events(&mut b)[..],
        [
            Event::Dropped {
                reason: DropReason::SecurityFailed,
                ..
            },
            Event::GroupDropped(GroupDropped {
                reason: GroupDropReason::FailedAuth,
                group: None,
                ..
            })
        ]
    ));
    // With no key of its Group Session ID: none available. The
    // destination address is reported when the transport gives it.
    b.set_group_keys(Vec::new());
    a.send_group(&real, 0x3333, 0x0010, 3, msg(b"hi", false), addr(99))
        .unwrap();
    let to = std::net::IpAddr::V6(crate::group::IANA_MULTICAST);
    for t in drain(&mut a) {
        b.receive_at(&t.data, addr(1), Some(to), t0);
    }
    assert!(matches!(
        &group_events(&mut b)[..],
        [
            Event::Dropped { .. },
            Event::GroupDropped(GroupDropped {
                reason: GroupDropReason::NoAvailableKey,
                to: Some(t),
                ..
            })
        ] if *t == to
    ));
}

// ----- message counter synchronization (4.18) --------------------------------

const SENDER: u64 = 0x5E5E;
const RECEIVER: u64 = 0x7E7E;

/// A sender (port 1) and a receiver (port 2) of group 7 on fabric 1, the
/// receiver's key cache-and-sync.
fn mcsp_pair() -> (MessageLayer, MessageLayer, GroupKey) {
    let mut a = layer(b"mcsp-a");
    let mut b = layer(b"mcsp-b");
    let k = gkey(1, 0x0101, 5, &[0x0007]);
    let mut cs = k.clone();
    cs.cache_and_sync = true;
    a.set_group_keys(vec![k.clone()]);
    a.set_group_node_ids([(1, SENDER)]);
    a.set_group_data_counter(Some(0));
    b.set_group_keys(vec![cs]);
    b.set_group_node_ids([(1, RECEIVER)]);
    (a, b, k)
}

fn send(a: &mut MessageLayer, k: &GroupKey, counter: u32, body: &[u8]) -> Vec<Transmit> {
    a.send_group(k, SENDER, 0x0007, counter, msg(body, false), addr(99))
        .unwrap();
    drain(a)
}

/// Runs B's timers until its MsgCounterSyncReq goes out; that request.
fn request_out(b: &mut MessageLayer, now: Instant) -> (Transmit, Instant) {
    let at = b.poll_timeout().expect("a request waits");
    assert!(at <= now + MSG_COUNTER_SYNC_REQ_JITTER, "{:?}", at - now);
    b.handle_timeout(at);
    let out = drain(b);
    let [t] = &out[..] else { panic!("{out:?}") };
    (t.clone(), at)
}

fn delivered(l: &mut MessageLayer) -> Vec<Vec<u8>> {
    events(l)
        .into_iter()
        .filter_map(|e| match e {
            Event::GroupMessage(g) => Some(g.payload),
            _ => None,
        })
        .collect()
}

// A data message under a cache-and-sync key from an unknown sender is
// held; after a random wait of at most MSG_COUNTER_SYNC_REQ_JITTER the
// receiver sends a MsgCounterSyncReq to the sender's unicast address:
// a group control message under the same key with S, DSIZ 1, P and C
// set, Session Type 1, the key's Group Session ID, its own Node ID as
// source and the sender as destination, a new exchange with I and R set
// and no A, and an 8-byte challenge. The sender answers with its data
// counter and the challenge; the receiver then takes the counter and
// delivers the held message, and later ones by the usual counter rules.
// req: CORE-4.18.3.1-001, CORE-4.18.3.1-002, CORE-4.18.3.1-003, CORE-4.18.3.2-001, CORE-4.18.3.2-002, CORE-4.18.3.2-003, CORE-4.18.4-003, CORE-4.18.5-001, CORE-4.18.5-002, CORE-4.18.5-003, CORE-4.18.5-004, CORE-4.18.5-005, CORE-4.18.5-006, CORE-4.18.5-007, CORE-4.18.5-008, CORE-4.18.5-009, CORE-4.18.5-010, CORE-4.18.5-011, CORE-4.18.5-012, CORE-4.18.5-013, CORE-4.18.5-014, CORE-4.18.5-017, CORE-4.18.5-018, CORE-4.18.5-019, CORE-4.18.5-020, CORE-4.18.5-037, CORE-4.18.6-001, CORE-4.18.6-002, CORE-4.18.6-003
#[test]
fn cache_and_sync_holds_the_message_until_mcsp() {
    let t0 = Instant::now();
    let (mut a, mut b, k) = mcsp_pair();
    deliver(&mut b, 1, &send(&mut a, &k, 500, b"on"), t0);
    assert!(delivered(&mut b).is_empty(), "held");
    assert!(b.counter_sync_pending(1, SENDER));
    let before = b.group_control_counter();
    let (req, at) = request_out(&mut b, t0);
    assert_eq!(req.to, addr(1), "to the sender's unicast address");
    let fixed = FixedHeader::parse(&req.data).unwrap();
    assert!(fixed.has_source());
    assert_eq!(fixed.dsiz(), 1);
    assert!(fixed.privacy() && fixed.control());
    assert_eq!(fixed.session_type(), SessionType::Group);
    assert_eq!(fixed.session_id, k.session_id);
    let o = open(&req.data, &k.key, NonceSource::Header).expect("under the same key");
    assert_eq!(o.header.source, Some(RECEIVER));
    assert_eq!(o.header.destination, Destination::Node(SENDER));
    // The Global Group Encrypted Control Message Counter, advanced.
    assert_eq!(o.header.counter, before.wrapping_add(1));
    assert_eq!(b.group_control_counter(), o.header.counter);
    let (ph, n) = PayloadHeader::decode(&o.payload).unwrap();
    assert!(ph.initiator && ph.reliable && ph.ack.is_none());
    assert_eq!(ph.protocol, ProtocolId::SECURE_CHANNEL);
    assert_eq!(ph.opcode, opcode::MSG_COUNTER_SYNC_REQ);
    let challenge = o.payload[n..].to_vec();
    assert_eq!(challenge.len(), 8);
    // The sender answers.
    deliver(&mut a, 2, std::slice::from_ref(&req), at);
    let rsp = drain(&mut a);
    let [r] = &rsp[..] else { panic!("{rsp:?}") };
    assert_eq!(r.to, addr(2));
    let ro = open(&r.data, &k.key, NonceSource::Header).unwrap();
    assert!(ro.header.control);
    assert_eq!(ro.header.destination, Destination::Node(RECEIVER));
    let (rph, rn) = PayloadHeader::decode(&ro.payload).unwrap();
    assert_eq!(rph.exchange_id, ph.exchange_id);
    assert_eq!(&ro.payload[rn..rn + 4], &500u32.to_le_bytes());
    assert_eq!(&ro.payload[rn + 4..], &challenge[..]);
    deliver(&mut b, 1, &rsp, at);
    assert_eq!(delivered(&mut b), vec![b"on".to_vec()]);
    assert!(!b.counter_sync_pending(1, SENDER));
    // Synchronized: no new request, later counters go through, replays
    // do not.
    deliver(&mut b, 1, &send(&mut a, &k, 501, b"next"), at);
    assert_eq!(delivered(&mut b), vec![b"next".to_vec()]);
    let replay = a.send_group(&k, SENDER, 7, 500, msg(b"on", false), addr(99));
    assert!(replay.is_ok());
    deliver(&mut b, 1, &drain(&mut a), at);
    assert!(delivered(&mut b).is_empty());
    assert!(b.poll_timeout().is_none());
}

// While a synchronization runs, more messages from the same peer under
// the same key wait on it (one request only) and are processed in the
// order they came once it completes.
// req: CORE-4.18.4-004, CORE-4.18.5-043
#[test]
fn messages_waiting_on_mcsp_keep_their_order() {
    let t0 = Instant::now();
    let (mut a, mut b, k) = mcsp_pair();
    // Sent 10, 11, 12; they arrive 10, 12, 11 and 11 again.
    let m10 = send(&mut a, &k, 10, b"1");
    let m11 = send(&mut a, &k, 11, b"2");
    let m12 = send(&mut a, &k, 12, b"3");
    let held: Vec<Transmit> = [&m10, &m12, &m11, &m11]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    deliver(&mut b, 1, &held, t0);
    let (req, at) = request_out(&mut b, t0);
    assert!(drain(&mut b).is_empty(), "one request");
    deliver(&mut a, 2, &[req], at);
    deliver(&mut b, 1, &drain(&mut a), at);
    assert_eq!(
        delivered(&mut b),
        vec![b"1".to_vec(), b"3".to_vec(), b"2".to_vec()]
    );
}

// A request unanswered for MSG_COUNTER_SYNC_TIMEOUT closes the
// synchronization and discards what waited on it; a later message starts
// a new one.
// req: CORE-4.11.2-001, CORE-4.18.5-015, CORE-4.18.5-016
#[test]
fn an_unanswered_mcsp_request_times_out() {
    let t0 = Instant::now();
    let (mut a, mut b, k) = mcsp_pair();
    deliver(&mut b, 1, &send(&mut a, &k, 40, b"x"), t0);
    let (_, at) = request_out(&mut b, t0);
    assert_eq!(b.poll_timeout(), Some(at + MSG_COUNTER_SYNC_TIMEOUT));
    b.handle_timeout(at + MSG_COUNTER_SYNC_TIMEOUT - Duration::from_millis(1));
    assert!(b.counter_sync_pending(1, SENDER));
    b.handle_timeout(at + MSG_COUNTER_SYNC_TIMEOUT);
    assert!(!b.counter_sync_pending(1, SENDER));
    let ev = events(&mut b);
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::Dropped {
                reason: DropReason::Unsynchronized,
                ..
            }
        )),
        "{ev:?}"
    );
    assert!(!ev.iter().any(|e| matches!(e, Event::GroupMessage(_))));
    let later = at + Duration::from_secs(1);
    deliver(&mut b, 1, &send(&mut a, &k, 41, b"y"), later);
    assert!(b.counter_sync_pending(1, SENDER));
}

// If the peer table has filled while the request was out, the answer
// cannot be kept: the held message is dropped as one from an untracked
// source, and reported as an undelivered group message like any other.
// req: CORE-4.16.1-003
#[test]
fn held_messages_are_dropped_and_reported_when_the_peer_cannot_be_tracked() {
    let t0 = Instant::now();
    let (mut a, mut b, k) = mcsp_pair();
    // One data peer per fabric, and a trust-first key from someone else.
    b.set_group_peer_limits(PeerLimits {
        data_per_fabric: 1,
        control_per_fabric: 2,
    });
    let other_key = gkey(1, 0x0202, 6, &[0x0008]);
    let mut keys = b.group_keys.clone();
    keys.push(other_key.clone());
    b.set_group_keys(keys);
    deliver(&mut b, 1, &send(&mut a, &k, 80, b"x"), t0);
    let (req, at) = request_out(&mut b, t0);
    let mut c = layer(b"mcsp-c");
    c.set_group_keys(vec![other_key.clone()]);
    c.send_group(&other_key, 0x0C0C, 0x0008, 5, msg(b"c", false), addr(99))
        .unwrap();
    deliver(&mut b, 3, &drain(&mut c), at);
    assert_eq!(delivered(&mut b), vec![b"c".to_vec()], "the slot is taken");
    deliver(&mut a, 2, &[req], at);
    deliver(&mut b, 1, &drain(&mut a), at);
    assert!(!b.counter_sync_pending(1, SENDER));
    let ev = events(&mut b);
    assert!(!ev.iter().any(|e| matches!(e, Event::GroupMessage(_))));
    assert!(ev.iter().any(|e| matches!(
        e,
        Event::Dropped {
            reason: DropReason::UntrackedPeer,
            ..
        }
    )));
    assert!(
        ev.iter().any(|e| matches!(
            e,
            Event::GroupDropped(GroupDropped {
                reason: GroupDropReason::GeneralError,
                group: Some((1, 0x0007)),
                ..
            })
        )),
        "{ev:?}"
    );
}

// A MsgCounterSyncRsp is taken only if it matches the request: a
// synchronization in progress with its source, the request's exchange,
// the challenge, and the Node IDs the other way round. Others are
// ignored and the synchronization goes on.
// req: CORE-4.18.5-038, CORE-4.18.5-039, CORE-4.18.5-040, CORE-4.18.5-041, CORE-4.18.5-042
#[test]
fn mismatched_mcsp_responses_are_ignored() {
    let t0 = Instant::now();
    let (mut a, mut b, k) = mcsp_pair();
    deliver(&mut b, 1, &send(&mut a, &k, 70, b"x"), t0);
    let (req, at) = request_out(&mut b, t0);
    let o = open(&req.data, &k.key, NonceSource::Header).unwrap();
    let (ph, n) = PayloadHeader::decode(&o.payload).unwrap();
    let challenge: [u8; 8] = o.payload[n..].try_into().unwrap();
    let mut counter = 900;
    let mut rsp = |src: u64, dst: u64, exchange: u16, response: [u8; 8]| {
        counter += 1;
        let p = PayloadHeader {
            initiator: false,
            reliable: true,
            ack: Some(o.header.counter),
            opcode: opcode::MSG_COUNTER_SYNC_RSP,
            exchange_id: exchange,
            protocol: ProtocolId::SECURE_CHANNEL,
        };
        let mut plain = Vec::new();
        p.encode(&mut plain);
        plain.extend_from_slice(&70u32.to_le_bytes());
        plain.extend_from_slice(&response);
        let h = MessageHeader {
            session_id: k.session_id,
            session_type: SessionType::Group,
            privacy: true,
            control: true,
            counter,
            source: Some(src),
            destination: Destination::Node(dst),
        };
        Transmit {
            to: addr(2),
            data: seal(&h, &plain, &k.key, src),
        }
    };
    let bad = [
        // Another source: no synchronization with it.
        rsp(0x9999, RECEIVER, ph.exchange_id, challenge),
        // Another exchange.
        rsp(SENDER, RECEIVER, ph.exchange_id.wrapping_add(1), challenge),
        // Another challenge.
        rsp(SENDER, RECEIVER, ph.exchange_id, [0; 8]),
        // Not to this node.
        rsp(SENDER, 0x1234, ph.exchange_id, challenge),
    ];
    deliver(&mut b, 1, &bad, at);
    assert!(delivered(&mut b).is_empty());
    assert!(b.counter_sync_pending(1, SENDER));
    deliver(
        &mut b,
        1,
        &[rsp(SENDER, RECEIVER, ph.exchange_id, challenge)],
        at,
    );
    assert_eq!(delivered(&mut b), vec![b"x".to_vec()]);
}

// The receiver of a MsgCounterSyncReq answers only one addressed to its
// own Node ID, and only if it sends group messages.
// req: CORE-4.18.5-020, CORE-4.18.5-021
#[test]
fn mcsp_requests_for_another_node_are_dropped() {
    let t0 = Instant::now();
    let (mut a, mut b, k) = mcsp_pair();
    deliver(&mut b, 1, &send(&mut a, &k, 5, b"x"), t0);
    let (req, at) = request_out(&mut b, t0);
    // To a node with another Node ID on the fabric: discarded.
    let mut c = layer(b"mcsp-c");
    c.set_group_keys(vec![k.clone()]);
    c.set_group_node_ids([(1, 0x4444)]);
    c.set_group_data_counter(Some(3));
    deliver(&mut c, 2, std::slice::from_ref(&req), at);
    assert!(drain(&mut c).is_empty());
    // A node that sends no group messages does not answer.
    let mut d = layer(b"mcsp-d");
    d.set_group_keys(vec![k.clone()]);
    d.set_group_node_ids([(1, SENDER)]);
    deliver(&mut d, 2, std::slice::from_ref(&req), at);
    assert!(drain(&mut d).is_empty());
    // The sender itself does.
    deliver(&mut a, 2, &[req], at);
    assert_eq!(drain(&mut a).len(), 1);
}

// Control messages and trust-first keys need no synchronization.
// req: CORE-4.18.4-002
#[test]
fn trust_first_keys_need_no_mcsp() {
    let t0 = Instant::now();
    let mut a = layer(b"tf-a");
    let mut b = layer(b"tf-b");
    let k = gkey(1, 0x0101, 5, &[0x0007]);
    b.set_group_keys(vec![k.clone()]);
    b.set_group_node_ids([(1, RECEIVER)]);
    deliver(&mut b, 1, &send(&mut a, &k, 9, b"now"), t0);
    assert_eq!(delivered(&mut b), vec![b"now".to_vec()]);
    assert!(b.poll_timeout().is_none());
}
