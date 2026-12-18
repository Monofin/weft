//! Matter over TCP (Core 4.5, 4.12.4, 4.15) end to end: a node that is a
//! TCP Server, sessions established over a connection and kept on it,
//! message framing, no MRP on TCP, connection loss and recovery, the
//! message size limit, reaping, and the std::net driver on real sockets.

mod support;

use std::io::{Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use support::NODE;
use support::wire::*;
use weft_dnssd::matter::{OperationalTxt, transport};
use weft_im::*;
use weft_message::header::{FixedHeader, MessageHeader, PayloadHeader};
use weft_message::{Link, StreamOutput};
use weft_node::io::{KeepAlive, TcpServer, TcpSettings, bind_tcp, tcp_listener_for};
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;
use weft_session::SessionEvent;
use weft_tlv::Value;

const BASIC: u32 = 0x0028;
const VENDOR_NAME: u32 = 0x0001;
const NODE_LABEL: u32 = 0x0005;

fn tcp_world(max: usize) -> World {
    let mut cfg = NodeConfig::new("eth0");
    cfg.tcp = Some(max);
    World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        Instant::now(),
    )
}

/// The message inside one framed TCP write: the four-octet little-endian
/// length must match what follows.
fn unframe(frame: &[u8]) -> &[u8] {
    assert!(frame.len() >= 4, "a frame has its length field");
    let n = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    assert_eq!(n, frame.len() - 4, "Message Length counts what follows it");
    &frame[4..]
}

// The node says it is a TCP Server in its operational TXT record and in
// its session parameters, with the size it takes over TCP; without TCP
// configured it says neither.
// req: CORE-4.3.4-011, CORE-4.13.1-007
#[test]
fn a_tcp_node_advertises_itself_as_tcp_server() {
    let mut w = tcp_world(64000);
    let a = w.admin();
    w.commission(a, NODE);
    let ops: Vec<_> = w
        .node
        .advertised()
        .into_iter()
        .filter(|s| s.service == "_matter._tcp")
        .collect();
    assert_eq!(ops.len(), 1);
    let txt = OperationalTxt::parse(&ops[0].txt);
    assert_eq!(txt.transports, transport::TCP_SERVER);
    assert!(ops[0].txt.iter().any(|t| t == b"T=4"));
    // CASE over UDP: the node's parameters say TCP Server and the size.
    let params = w.admins[a].events.iter().find_map(|e| match e {
        SessionEvent::CaseEstablished { peer_params, .. } => *peer_params,
        _ => None,
    });
    let p = params.expect("the node sends its session parameters");
    assert_eq!(p.supported_transports, transport::TCP_SERVER);
    assert_eq!(p.max_tcp_message_size, Some(64000));

    // A node without TCP: no T key, MRP only, no size.
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    w.commission(a, NODE);
    let op = w
        .node
        .advertised()
        .into_iter()
        .find(|s| s.service == "_matter._tcp")
        .unwrap();
    assert!(!op.txt.iter().any(|t| t.starts_with(b"T=")));
    let p = w.admins[a]
        .events
        .iter()
        .find_map(|e| match e {
            SessionEvent::CaseEstablished { peer_params, .. } => *peer_params,
            _ => None,
        })
        .unwrap();
    assert_eq!((p.supported_transports, p.max_tcp_message_size), (0, None));
}

// CASE over a TCP connection: the session stays on that connection, every
// message the node writes carries the four-octet Message Length, the
// handshake's messages carry neither the R flag nor acknowledgements, and
// nothing is ever retransmitted. UDP datagrams carry no length field.
// req: CORE-4.5-001, CORE-4.5-002, CORE-4.5-003, CORE-4.5-004, CORE-4.5.1-001, CORE-4.5.1-002, CORE-4.12.4-002, CORE-4.15-001
#[test]
fn case_over_tcp_frames_every_message_and_skips_mrp() {
    let mut w = tcp_world(64000);
    let a = w.admin();
    w.commission(a, NODE);
    let udp_before = w.sniff.len();
    let s = w.case_tcp(a, NODE).expect("CASE over TCP");
    // The session runs on the connection, on both sides.
    let mine = w.tcp[0].1;
    assert_eq!(
        w.admins[a].sm.message_layer().session_link(s),
        Some(Link::Tcp(mine))
    );
    assert_eq!(w.sniff.len(), udp_before, "nothing went over UDP");
    assert!(!w.tcp_sniff.is_empty());
    for frame in &w.tcp_sniff {
        let m = unframe(frame);
        let f = FixedHeader::parse(m).expect("a message header follows the length");
        if f.is_unsecured() {
            // Sigma2 and the like are in the clear: no R, no A.
            let (_, at) = MessageHeader::decode(m).unwrap();
            let (ph, _) = PayloadHeader::decode(&m[at..]).unwrap();
            assert!(!ph.reliable, "no R flag over TCP");
            assert_eq!(ph.ack, None, "no MRP acknowledgement over TCP");
        }
    }
    // The node's UDP datagrams are messages themselves, no length first.
    for d in &w.sniff {
        assert!(FixedHeader::parse(d).is_ok());
    }

    // A read over the session goes over TCP and is answered there.
    let before = w.tcp_sniff.len();
    let v = w.read(a, s, BASIC, VENDOR_NAME).unwrap();
    assert!(matches!(v, Value::Utf8(_)));
    assert!(w.tcp_sniff.len() > before);
    assert_eq!(w.sniff.len(), udp_before);
    // No timers of MRP: nothing goes again, however long we wait.
    let written = w.tcp_sniff.len();
    w.advance(Duration::from_secs(60));
    assert_eq!(w.tcp_sniff.len(), written);
}

// With one peer the node holds a session over MRP and another over TCP at
// once, each on its own transport.
// req: CORE-4.15.1-001
#[test]
fn a_peer_may_have_an_mrp_and_a_tcp_session() {
    let mut w = tcp_world(64000);
    let a = w.admin();
    let (_, udp) = w.commission(a, NODE);
    let tcp = w.case_tcp(a, NODE).unwrap();
    assert_ne!(udp, tcp);
    let l = w.admins[a].sm.message_layer();
    assert_eq!(l.session_link(udp), Some(Link::Udp));
    assert!(matches!(l.session_link(tcp), Some(Link::Tcp(_))));
    let (u0, t0) = (w.sniff.len(), w.tcp_sniff.len());
    w.read(a, udp, BASIC, VENDOR_NAME).unwrap();
    assert!(w.sniff.len() > u0);
    assert_eq!(w.tcp_sniff.len(), t0);
    let u1 = w.sniff.len();
    w.read(a, tcp, BASIC, VENDOR_NAME).unwrap();
    assert!(w.tcp_sniff.len() > t0);
    assert_eq!(w.sniff.len(), u1);
}

// The peer closes the connection: the node closes its end, the exchanges
// on it end (a subscription over it reports no more), and the session is
// kept but unusable until the peer reaches it over a new connection,
// after which it works again on the new one.
// req: CORE-4.15.2.2-001, CORE-4.15.2.2-002, CORE-4.15.1-002
#[test]
fn a_closed_connection_ends_its_exchanges_and_the_session_waits() {
    let mut w = tcp_world(64000);
    let a = w.admin();
    let (_, udp) = w.commission(a, NODE);
    let s = w.case_tcp(a, NODE).unwrap();
    let path = AttributePath::new(0, BASIC, NODE_LABEL);
    assert!(w.subscribe_attributes(a, s, vec![path], 60).is_some());
    w.take_attribute_reports(a);
    let (mine, theirs) = (w.tcp[0].1, w.tcp[0].2);

    // The admin closes its end; the node is told the peer closed.
    let now = w.now;
    w.admins[a].sm.layer().close_connection(mine, now);
    w.pump();
    assert!(w.tcp.is_empty());
    // The node closed its own end too.
    w.node.tcp_closed(theirs, now).unwrap(); // a second report changes nothing
    assert!(w.node.poll_tcp().is_none());

    // A change the subscription covers: nothing goes over TCP any more.
    let written = w.tcp_sniff.len();
    let st = w
        .write(a, udp, path, Value::Utf8("kitchen".into()))
        .unwrap();
    assert_eq!(st, vec![Status::SUCCESS]);
    w.advance(Duration::from_secs(5));
    assert_eq!(w.tcp_sniff.len(), written);
    assert!(w.take_attribute_reports(a).is_empty());

    // The admin's session is lost too, and cannot carry anything.
    assert_eq!(
        w.admins[a].sm.message_layer().session_link(s),
        Some(Link::Lost)
    );
    assert_eq!(
        w.admins[a].sm.layer().new_exchange(s),
        Err(weft_message::SendError::NotConnected)
    );

    // A new connection; the admin puts the session on it and uses it: the
    // node follows the authentic message to the new connection.
    let c = w.connect_tcp(a).unwrap();
    w.admins[a].sm.layer().set_session_link(s, Link::Tcp(c));
    let v = w.read(a, s, BASIC, NODE_LABEL).unwrap();
    assert_eq!(v, Value::Utf8("kitchen".into()));
}

// A Message Length beyond what the node takes over TCP closes the
// connection without reading the message. Each session has the limit of
// its own transport: the UDP one on MRP, the configured one on TCP.
// req: CORE-4.15.2.3-001, CORE-4.15.2.3-002
#[test]
fn an_oversized_message_closes_the_connection() {
    let mut w = tcp_world(2000);
    let a = w.admin();
    let (_, udp) = w.commission(a, NODE);
    let s = w.case_tcp(a, NODE).unwrap();
    let l = w.admins[a].sm.message_layer();
    assert_eq!(l.max_message_size(s), Some(2000));
    assert_eq!(
        l.max_message_size(udp),
        Some(weft_message::layer::MAX_UDP_MESSAGE_SIZE)
    );
    // A read over TCP still works within the limit.
    w.read(a, s, BASIC, VENDOR_NAME).unwrap();
    let theirs = w.tcp[0].2;
    let now = w.now;
    // 2001 octets announced: refused at the length field.
    w.node
        .receive_tcp(theirs, &2001u32.to_le_bytes(), now)
        .unwrap();
    let mut closed = false;
    while let Some(o) = w.node.poll_tcp() {
        if o == (StreamOutput::Close { connection: theirs }) {
            closed = true;
        }
    }
    assert!(closed, "the node closes the connection");
    // The UDP session goes on.
    w.read(a, udp, BASIC, VENDOR_NAME).unwrap();
}

// Connections no session uses are reaped when room is needed: with the
// node full, a new connection closes the quietest unused one.
// req: CORE-4.15.2.2-006
#[test]
fn unused_connections_are_reaped_for_new_ones() {
    let mut w = tcp_world(64000);
    let a = w.admin();
    w.commission(a, NODE);
    let s = w.case_tcp(a, NODE).unwrap();
    let used = w.tcp[0].1;
    let first_idle = w.connect_tcp(a).unwrap();
    let mut n = 2;
    // Fill the node up.
    loop {
        let before = w.tcp.len();
        w.advance(Duration::from_millis(10));
        let c = w.connect_tcp(a).unwrap();
        n += 1;
        if w.tcp.len() == before {
            // The new one took the place of another.
            assert!(w.tcp.iter().any(|t| t.1 == c));
            break;
        }
        assert!(n < 100, "the node reaps at some point");
    }
    // The quietest unused one went; the one with the session stayed.
    assert!(!w.tcp.iter().any(|t| t.1 == first_idle));
    assert!(w.tcp.iter().any(|t| t.1 == used));
    w.read(a, s, BASIC, VENDOR_NAME).unwrap();
}

// The std::net driver: a real listener on the loopback, a client that
// speaks Matter over a real TCP socket, CASE and a read over it, and the
// keep-alive settings applied to accepted connections.
// req: CORE-4.15.2.1-001, CORE-4.5-001, CORE-4.15.2.2-001
#[test]
fn the_std_net_driver_carries_matter_over_tcp() {
    let mut w = tcp_world(64000);
    let a = w.admin();
    w.commission(a, NODE);
    let listener = bind_tcp(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let ka = KeepAlive {
        time: Duration::from_secs(30),
        interval: Duration::from_secs(5),
        probes: 4,
    };
    let mut server = TcpServer::new(
        listener,
        TcpSettings {
            keep_alive: Some(ka),
            user_timeout: Some(Duration::from_secs(20)),
        },
    );
    let mut client = TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).unwrap();
    client.set_nonblocking(true).unwrap();
    let mut buf = vec![0u8; 65536];
    // Wait (bounded by the loopback, which delivers at once) for the
    // accept.
    for _ in 0..1000 {
        server.accept(&mut w.node).unwrap();
        if server.streams().count() == 1 {
            break;
        }
        std::thread::yield_now();
    }
    assert_eq!(server.streams().count(), 1);
    let accepted = server.streams().next().unwrap().0;
    let sock = socket2::SockRef::from(accepted);
    assert!(sock.keepalive().unwrap());
    assert_eq!(sock.tcp_keepalive_time().unwrap(), ka.time);
    assert_eq!(sock.tcp_keepalive_interval().unwrap(), ka.interval);
    assert_eq!(sock.tcp_keepalive_retries().unwrap(), ka.probes);
    assert_eq!(
        sock.tcp_user_timeout().unwrap(),
        Some(Duration::from_secs(20))
    );

    let now = w.now;
    let peer: SocketAddr = (Ipv6Addr::LOCALHOST, port).into();
    let mine = w.admins[a].sm.connected(peer, now);
    w.admins[a].sm.start_case_over(mine, 1, NODE, now).unwrap();
    // Shuttle bytes both ways until CASE is done.
    let mut shuttle = |w: &mut World, server: &mut TcpServer, rounds: usize| {
        for _ in 0..rounds {
            let now = w.now;
            while let Some(o) = w.admins[a].sm.poll_stream() {
                if let StreamOutput::Send { data, .. } = o {
                    client.write_all(&data).unwrap();
                }
            }
            server.accept(&mut w.node).unwrap();
            server.read(&mut w.node, &mut buf).unwrap();
            server.flush(&mut w.node).unwrap();
            let mut got = [0u8; 65536];
            loop {
                match client.read(&mut got) {
                    Ok(0) => break,
                    Ok(n) => w.admins[a].sm.receive_stream(mine, &got[..n], now),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("{e}"),
                }
            }
            w.pump();
            std::thread::yield_now();
        }
    };
    let established = |w: &World| {
        w.admins[a].events.iter().find_map(|e| match e {
            SessionEvent::CaseEstablished { session, .. } => Some(*session),
            _ => None,
        })
    };
    w.admins[a].events.clear();
    for _ in 0..200 {
        shuttle(&mut w, &mut server, 1);
        if established(&w).is_some() {
            break;
        }
    }
    let s = established(&w).expect("CASE over a real TCP socket");
    assert_eq!(
        w.admins[a].sm.message_layer().session_link(s),
        Some(Link::Tcp(mine))
    );

    // The client closes: the driver tells the node, which drops the
    // connection, and the server no longer holds it.
    drop(client);
    for _ in 0..1000 {
        server.read(&mut w.node, &mut buf).unwrap();
        server.flush(&mut w.node).unwrap();
        if server.streams().count() == 0 {
            break;
        }
        std::thread::yield_now();
    }
    assert_eq!(server.streams().count(), 0);
}

// A client that loses its connection waits a random time within a
// growing Fibonacci step before connecting again, and drops that wait
// when the same peer connects to it first.
// req: CORE-4.15.2.2-003, CORE-4.15.2.2-004, CORE-4.15.2.2-005
#[test]
fn reconnection_backs_off_and_yields_to_the_peer() {
    use weft_message::tcp::Reconnect;
    let peer: SocketAddr = "[fe80::9%1]:5540".parse().unwrap();
    let unit = Duration::from_secs(1);
    let mut r = Reconnect::new(peer, unit);
    let mut d = support::drbg();
    let t0 = Instant::now();
    // Steps of 1, 1, 2, 3, 5, 8 units: each wait lies within its step.
    for step in [1u64, 1, 2, 3, 5, 8] {
        let at = r.closed(t0, &mut d);
        assert!(
            at >= t0 && at <= t0 + unit * step as u32,
            "within step {step}"
        );
        assert_eq!(r.due(), Some(at));
    }
    // Different draws: two peers seldom pick the same moment.
    let mut a = Reconnect::new(peer, unit);
    let mut b = Reconnect::new(peer, unit);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..8 {
        seen.insert(a.closed(t0, &mut d));
        seen.insert(b.closed(t0, &mut d));
    }
    assert!(seen.len() > 8);
    // Due only once its time has come.
    let at = r.due().unwrap();
    assert!(!r.take_due(at - Duration::from_millis(1)) || at == t0);
    r.closed(t0, &mut d);
    // Another peer's connection changes nothing; this peer's drops the
    // wait, and the sequence starts over.
    assert!(!r.peer_connected("fe80::7".parse().unwrap()));
    assert!(r.due().is_some());
    assert!(r.peer_connected(peer.ip()));
    assert_eq!(r.due(), None);
    let at = r.closed(t0, &mut d);
    assert!(at <= t0 + unit);
    r.connected();
    assert_eq!(r.due(), None);
}

// A node that says it is a TCP Server listens: the loop's driver binds a
// listener on the node's UDP port when the application gave none, and
// connections to it are accepted. A node without TCP gets no listener.
// req: CORE-4.3.4-015
#[test]
fn a_tcp_server_node_always_listens() {
    let mut w = tcp_world(64000);
    let a = w.admin();
    w.commission(a, NODE);
    assert!(w.node.tcp_server());
    let udp = std::net::UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).unwrap();
    let port = udp.local_addr().unwrap().port();
    let mut server = tcp_listener_for(&w.node, &udp, None)
        .unwrap()
        .expect("a listener");
    assert_eq!(server.listener().local_addr().unwrap().port(), port);
    let _client = TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).unwrap();
    for _ in 0..1000 {
        server.accept(&mut w.node).unwrap();
        if server.streams().count() == 1 {
            break;
        }
        std::thread::yield_now();
    }
    assert_eq!(server.streams().count(), 1);

    let w = World::new(CommissioningFlow::Standard);
    assert!(!w.node.tcp_server());
    assert!(tcp_listener_for(&w.node, &udp, None).unwrap().is_none());
}
